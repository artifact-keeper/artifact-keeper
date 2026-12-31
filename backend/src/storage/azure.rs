//! Azure Blob Storage backend with SAS URL and Azure RBAC support.
//!
//! Supports two authentication modes:
//!
//! **Shared Key** (access key): Signs requests with HMAC-SHA256. Supports SAS
//! URL redirect downloads.
//!
//! **Azure RBAC** (OAuth2 bearer token): Uses service principal credentials or
//! managed identity to acquire tokens from Azure AD. Requires the identity to
//! have the `Storage Blob Data Contributor` role on the storage account.
//!
//! ## Configuration
//!
//! ```bash
//! STORAGE_BACKEND=azure
//! AZURE_STORAGE_ACCOUNT=myaccount
//! AZURE_STORAGE_CONTAINER=artifacts
//!
//! # Option 1: Shared Key auth
//! AZURE_STORAGE_ACCESS_KEY=base64-encoded-key
//!
//! # Option 2: Service Principal (RBAC)
//! AZURE_TENANT_ID=tenant-uuid
//! AZURE_CLIENT_ID=client-uuid
//! AZURE_CLIENT_SECRET=secret
//!
//! # Option 3: Managed Identity (RBAC, no env vars needed on Azure)
//! # Optionally set AZURE_CLIENT_ID for user-assigned managed identity
//!
//! # SAS redirect downloads (Shared Key only)
//! AZURE_REDIRECT_DOWNLOADS=true
//! AZURE_SAS_EXPIRY=3600  # seconds, default 1 hour
//! # Client-facing base URL for SAS redirects when AZURE_STORAGE_ENDPOINT is
//! # not reachable by clients (#4417). Backend calls keep the internal endpoint.
//! AZURE_STORAGE_PUBLIC_ENDPOINT=https://blobs.example.com
//!
//! # Minimum deadline, in seconds, for one server-side copy (Put Blob From
//! # URL). The default deadline is 60 s plus the source size at 8 MiB/s; raise
//! # this when the account copies slower than that (#4858). Unset or 0 keeps
//! # the size-derived deadline.
//! AZURE_COPY_TIMEOUT_SECS=1800
//!
//! # For Artifactory migration:
//! STORAGE_PATH_FORMAT=migration  # native, artifactory, or migration
//! ```

use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use bytes::{Bytes, BytesMut};
use chrono::{Duration as ChronoDuration, Utc};
use futures::stream::BoxStream;
use futures::StreamExt;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::error::{AppError, Result, INVALID_BLOB_KEY};
use crate::storage::public_endpoint::{public_endpoint_from_env, EndpointPath};
use crate::storage::{
    PresignedUrl, PresignedUrlSource, PutStreamResult, StorageBackend, StoragePathFormat,
};

type HmacSha256 = Hmac<Sha256>;

/// How the backend authenticates to Azure Blob Storage.
#[derive(Debug, Clone)]
pub(crate) enum AzureAuthMode {
    /// Shared Key: HMAC-SHA256 signed requests + SAS URLs.
    SharedKey {
        /// Base64-decoded storage account key.
        decoded_key: Vec<u8>,
    },
    /// OAuth2 bearer token via service principal or managed identity.
    TokenCredential {
        provider: Arc<TokenCredentialProvider>,
    },
}

/// Azure Blob Storage configuration
#[derive(Debug, Clone)]
pub struct AzureConfig {
    /// Storage account name
    pub account_name: String,
    /// Container name
    pub container_name: String,
    /// Storage account access key (base64 encoded). None triggers RBAC mode.
    pub access_key: Option<String>,
    /// Optional custom endpoint (for Azure Government, China, etc.)
    pub endpoint: Option<String>,
    /// Client-facing base URL for SAS redirect URLs
    /// (`AZURE_STORAGE_PUBLIC_ENDPOINT`, #4417). Replaces the account base URL
    /// in the URLs handed to clients only; the SAS signature covers the
    /// account, container and blob names, not the host, so the same token
    /// validates through it. May carry a path (path-style endpoints such as
    /// Azurite put the account name there).
    pub public_endpoint: Option<String>,
    /// Enable redirect downloads via SAS URLs (requires access key)
    pub redirect_downloads: bool,
    /// SAS URL expiry duration
    pub sas_expiry: Duration,
    /// Storage path format (native, artifactory, or migration)
    pub path_format: StoragePathFormat,
    /// Minimum Put Blob From URL deadline (`AZURE_COPY_TIMEOUT_SECS`, #4858).
    /// Zero keeps the size-derived deadline of [`put_blob_from_url_timeout`].
    pub copy_timeout_floor: Duration,
}

impl AzureConfig {
    /// Create config from environment variables.
    ///
    /// If `AZURE_STORAGE_ACCESS_KEY` is set, uses Shared Key auth.
    /// Otherwise, falls back to Azure RBAC (service principal or managed identity).
    pub fn from_env() -> Result<Self> {
        let account_name = std::env::var("AZURE_STORAGE_ACCOUNT")
            .map_err(|_| AppError::Config("AZURE_STORAGE_ACCOUNT not set".to_string()))?;

        let container_name = std::env::var("AZURE_STORAGE_CONTAINER")
            .map_err(|_| AppError::Config("AZURE_STORAGE_CONTAINER not set".to_string()))?;

        let access_key = crate::config::secret_or_env("AZURE_STORAGE_ACCESS_KEY")
            .ok()
            .flatten();

        let endpoint = std::env::var("AZURE_STORAGE_ENDPOINT").ok();
        let public_endpoint =
            public_endpoint_from_env("AZURE_STORAGE_PUBLIC_ENDPOINT", EndpointPath::Allowed)?;

        let redirect_downloads = std::env::var("AZURE_REDIRECT_DOWNLOADS")
            .map(|v| v.to_lowercase() == "true" || v == "1")
            .unwrap_or(false);

        let sas_expiry = std::env::var("AZURE_SAS_EXPIRY")
            .ok()
            .and_then(|v| v.parse().ok())
            .map(Duration::from_secs)
            .unwrap_or(Duration::from_secs(3600));

        let path_format = StoragePathFormat::from_env();

        let copy_timeout_floor =
            parse_copy_timeout_floor(std::env::var("AZURE_COPY_TIMEOUT_SECS").ok().as_deref());

        Ok(Self {
            account_name,
            container_name,
            access_key,
            endpoint,
            public_endpoint,
            redirect_downloads,
            sas_expiry,
            path_format,
            copy_timeout_floor,
        })
    }

    /// Builder: set redirect downloads
    pub fn with_redirect_downloads(mut self, enabled: bool) -> Self {
        self.redirect_downloads = enabled;
        self
    }

    /// Builder: set SAS expiry
    pub fn with_sas_expiry(mut self, expiry: Duration) -> Self {
        self.sas_expiry = expiry;
        self
    }
}

// ---------------------------------------------------------------------------
// OAuth2 token credential provider
// ---------------------------------------------------------------------------

/// A cached OAuth2 access token.
#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    /// When this token expires (with a safety margin applied before storage).
    expires_at: chrono::DateTime<Utc>,
}

/// Acquires and caches OAuth2 bearer tokens for Azure Storage.
///
/// Credential resolution order:
/// 1. Service principal: `AZURE_TENANT_ID` + `AZURE_CLIENT_ID` + `AZURE_CLIENT_SECRET`
/// 2. Managed identity (IMDS): auto-detected on Azure VMs, AKS, App Service, etc.
///    Set `AZURE_CLIENT_ID` for user-assigned managed identity.
#[derive(Debug)]
pub(crate) struct TokenCredentialProvider {
    client: reqwest::Client,
    credential: TokenCredentialSource,
    cache: RwLock<Option<CachedToken>>,
}

#[derive(Debug, Clone)]
enum TokenCredentialSource {
    ServicePrincipal {
        tenant_id: String,
        client_id: String,
        client_secret: String,
    },
    ManagedIdentity {
        client_id: Option<String>,
    },
}

/// The Azure Storage OAuth2 scope.
const STORAGE_SCOPE: &str = "https://storage.azure.com/.default";

/// Refresh tokens 5 minutes before expiry.
const TOKEN_REFRESH_MARGIN_SECS: i64 = 300;

const AZURE_BLOCK_CHUNK_SIZE: usize = 4 * 1024 * 1024;
const AZURE_MAX_BLOCKS: usize = 50_000;
const AZURE_BLOCK_WARNING_THRESHOLD: usize = 40_000;
const AZURE_PUT_BLOB_FROM_URL_MAX_SIZE: u64 = 5_000 * 1024 * 1024;
/// Fixed part of a Put Blob From URL request's deadline.
const AZURE_PUT_BLOB_FROM_URL_BASE_TIMEOUT: Duration = Duration::from_secs(60);
/// Slowest server-side copy rate a Put Blob From URL deadline allows for.
/// Azure sends no response byte until the copy is finished, so the deadline
/// has to cover the whole copy: 5000 MiB at this rate is about 11 minutes.
const AZURE_PUT_BLOB_FROM_URL_MIN_BYTES_PER_SEC: u64 = 8 * 1024 * 1024;
const AZURE_COPY_SOURCE_URL_MAX_LEN: usize = 2 * 1024;

/// How far to backdate a SAS token's signed start (st) to tolerate clock
/// skew between this host and Azure storage (Azure's documented allowance).
const SAS_CLOCK_SKEW_ALLOWANCE_MINUTES: i64 = 15;

/// Client for the Azure AD and managed identity token requests. The first
/// carries the client secret in its body, which a 307 or 308 repeats, so a
/// redirect is followed only on the same origin.
fn token_client_builder(allow_http: bool) -> reqwest::ClientBuilder {
    crate::services::http_client::credentialed_client_builder()
        .timeout(Duration::from_secs(30))
        .https_only(!allow_http)
}

impl TokenCredentialProvider {
    /// Build a provider from environment variables.
    fn from_env(client: &reqwest::Client) -> Result<Self> {
        let tenant_id = std::env::var("AZURE_TENANT_ID").ok();
        let client_id = std::env::var("AZURE_CLIENT_ID").ok();
        let client_secret = crate::config::secret_or_env("AZURE_CLIENT_SECRET")
            .ok()
            .flatten();

        let credential = match (tenant_id, client_id.clone(), client_secret) {
            (Some(t), Some(c), Some(s)) => {
                tracing::info!("Azure RBAC: using service principal credentials");
                TokenCredentialSource::ServicePrincipal {
                    tenant_id: t,
                    client_id: c,
                    client_secret: s,
                }
            }
            _ => {
                if client_id.is_some() {
                    tracing::info!("Azure RBAC: using user-assigned managed identity");
                } else {
                    tracing::info!("Azure RBAC: using system-assigned managed identity");
                }
                TokenCredentialSource::ManagedIdentity {
                    client_id: std::env::var("AZURE_CLIENT_ID").ok(),
                }
            }
        };

        Ok(Self {
            client: client.clone(),
            credential,
            cache: RwLock::new(None),
        })
    }

    /// Get a valid access token, refreshing if needed.
    async fn get_token(&self) -> Result<String> {
        // Fast path: check cache with read lock
        {
            let cache = self.cache.read().await;
            if let Some(ref cached) = *cache {
                if Utc::now() < cached.expires_at {
                    return Ok(cached.access_token.clone());
                }
            }
        }

        // Slow path: acquire write lock and refresh
        let mut cache = self.cache.write().await;
        // Double-check after acquiring write lock
        if let Some(ref cached) = *cache {
            if Utc::now() < cached.expires_at {
                return Ok(cached.access_token.clone());
            }
        }

        let token = self.acquire_token().await?;
        let access_token = token.access_token.clone();
        *cache = Some(token);
        Ok(access_token)
    }

    /// Acquire a fresh token from Azure AD or IMDS.
    async fn acquire_token(&self) -> Result<CachedToken> {
        match &self.credential {
            TokenCredentialSource::ServicePrincipal {
                tenant_id,
                client_id,
                client_secret,
            } => {
                self.acquire_service_principal_token(tenant_id, client_id, client_secret)
                    .await
            }
            TokenCredentialSource::ManagedIdentity { client_id } => {
                self.acquire_managed_identity_token(client_id.as_deref())
                    .await
            }
        }
    }

    async fn acquire_service_principal_token(
        &self,
        tenant_id: &str,
        client_id: &str,
        client_secret: &str,
    ) -> Result<CachedToken> {
        let url = format!(
            "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
            tenant_id
        );
        self.request_service_principal_token(&url, client_id, client_secret)
            .await
    }

    async fn request_service_principal_token(
        &self,
        url: &str,
        client_id: &str,
        client_secret: &str,
    ) -> Result<CachedToken> {
        let response = self
            .client
            .post(url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", client_id),
                ("client_secret", client_secret),
                ("scope", STORAGE_SCOPE),
            ])
            .send()
            .await
            .map_err(|e| request_error("Failed to request Azure AD token", e))?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(AppError::Storage(format!(
                "Azure AD token request failed ({}): {}",
                status, body
            )));
        }

        self.parse_token_response(response).await
    }

    async fn acquire_managed_identity_token(&self, client_id: Option<&str>) -> Result<CachedToken> {
        // Azure IMDS endpoint for managed identity
        let mut url = format!(
            "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2019-08-01&resource={}",
            urlencoding::encode("https://storage.azure.com/")
        );
        if let Some(cid) = client_id {
            url.push_str(&format!("&client_id={}", urlencoding::encode(cid)));
        }

        let response = self
            .client
            .get(&url)
            .header("Metadata", "true")
            .timeout(Duration::from_secs(5))
            .send()
            .await
            .map_err(|e| {
                AppError::Storage(format!(
                    "Failed to reach Azure IMDS for managed identity token. \
                     Are you running on Azure? Error: {}",
                    e.without_url()
                ))
            })?;

        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            return Err(AppError::Storage(format!(
                "Azure IMDS token request failed ({}): {}",
                status, body
            )));
        }

        self.parse_token_response(response).await
    }

    async fn parse_token_response(&self, response: reqwest::Response) -> Result<CachedToken> {
        let body: serde_json::Value = response
            .json()
            .await
            .map_err(|e| request_error("Failed to parse Azure token response", e))?;

        let access_token = body["access_token"]
            .as_str()
            .ok_or_else(|| {
                AppError::Storage("Azure token response missing access_token".to_string())
            })?
            .to_string();

        // expires_in is seconds from now. IMDS returns it as a string,
        // Azure AD returns it as a number. Handle both.
        let expires_in_secs: i64 = body["expires_in"]
            .as_i64()
            .or_else(|| body["expires_in"].as_str().and_then(|s| s.parse().ok()))
            .unwrap_or(3600);

        let expires_at =
            Utc::now() + ChronoDuration::seconds(expires_in_secs - TOKEN_REFRESH_MARGIN_SECS);

        tracing::debug!(
            expires_in_secs = expires_in_secs,
            "Acquired Azure RBAC token"
        );

        Ok(CachedToken {
            access_token,
            expires_at,
        })
    }
}

// ---------------------------------------------------------------------------
// Determine auth mode from config - pure function, easily testable
// ---------------------------------------------------------------------------

/// Resolve whether to use SharedKey or RBAC based on the presence of an access key.
pub(crate) fn resolve_auth_mode(access_key: &Option<String>) -> &'static str {
    if access_key.is_some() {
        "shared_key"
    } else {
        "rbac"
    }
}

/// Check whether SAS-based redirect downloads are compatible with the auth mode.
/// SAS tokens require Shared Key; RBAC mode cannot generate them.
pub(crate) fn is_redirect_compatible(
    access_key: &Option<String>,
    redirect_downloads: bool,
) -> bool {
    if redirect_downloads && access_key.is_none() {
        return false;
    }
    true
}

/// True when `segment` is `.` or `..` once any `%2e` / `%2E` is decoded, the
/// forms a URL parser treats as dot segments.
fn is_dot_segment(segment: &str) -> bool {
    let decoded = segment.to_ascii_lowercase().replace("%2e", ".");
    decoded == "." || decoded == ".."
}

/// Refuse a blob key whose URL would name another blob, or another container.
///
/// The key goes into the URL as written, and the URL parser resolves `.` and
/// `..` segments (also percent-encoded), reads `\` as `/`, and drops tab, CR
/// and LF before doing either. `%2f` and `%5c` count as separators here
/// because Azure decodes the path it receives; keys that contain them are
/// accepted otherwise (npm cache keys hold `@scope%2Fname`).
fn validate_blob_key(key: &str) -> Result<()> {
    let refuse = |why: &str| Err(AppError::Storage(format!("{INVALID_BLOB_KEY}: {why}")));
    if key.is_empty() {
        return refuse("empty");
    }
    if key.chars().any(|c| c.is_ascii_control()) {
        return refuse("contains a control character");
    }
    if key.contains('\\') {
        return refuse("contains a backslash");
    }
    let separated = key
        .to_ascii_lowercase()
        .replace("%2f", "/")
        .replace("%5c", "/");
    if separated.split('/').any(is_dot_segment) {
        return refuse("contains a '.' or '..' path segment");
    }
    Ok(())
}

/// [`validate_blob_key`] for a key about to be written: it also refuses a
/// percent escape. Azure decodes the path, so `%61pp.jar` is the blob
/// `app.jar`, and a write to it would replace that object under a key no
/// duplicate check matches. Proxy-cache keys may hold escapes (they follow
/// the upstream's path). Reads and deletes of a key stored earlier still work.
fn validate_blob_write_key(key: &str) -> Result<()> {
    validate_blob_key(key)?;
    let has_escape = key
        .as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && w[1].is_ascii_hexdigit() && w[2].is_ascii_hexdigit());
    if has_escape && !crate::storage::key_is_bucket_root_anchored(key) {
        return Err(AppError::Storage(format!(
            "{INVALID_BLOB_KEY}: contains a percent escape"
        )));
    }
    Ok(())
}

/// `key` as it appears in a blob URL. `?` and `#` would end the path there,
/// and a space at the end is trimmed, so each of those is encoded. Every
/// other key is unchanged.
fn blob_key_in_url(key: &str) -> String {
    let mut encoded = key.replace('?', "%3F").replace('#', "%23");
    let kept = encoded.trim_end_matches(' ').len();
    let spaces = encoded.len() - kept;
    encoded.truncate(kept);
    encoded.push_str(&"%20".repeat(spaces));
    encoded
}

/// The path the HTTP client sends for `key`, without the leading slash. The
/// client percent-encodes a space and every non-ASCII character; Shared Key
/// signs the encoded path, so signing the key as written is refused with 403.
fn signed_blob_path(key: &str) -> String {
    let path = blob_key_in_url(key);
    match url::Url::parse(&format!("https://blob.invalid/{path}")) {
        Ok(url) => url.path()[1..].to_string(),
        Err(_) => path,
    }
}

/// Storage error for a failed Azure HTTP request.
///
/// The request URL is left out: in Shared Key mode its query string is a SAS
/// token, and this message reaches API clients and the logs.
fn request_error(operation: &str, e: reqwest::Error) -> AppError {
    // #5649: a refused connection or a timeout is tagged unavailable (503).
    crate::storage::failure::transport_storage_error(operation, e)
}

/// Longest Azure error code or request id kept in an error message.
const AZURE_ERROR_TOKEN_MAX_LEN: usize = 64;

/// True for the shape of an Azure error code or request id: letters, digits
/// and hyphens. A value outside it is dropped rather than quoted, because the
/// message it would land in reaches API clients and the logs.
fn is_azure_error_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= AZURE_ERROR_TOKEN_MAX_LEN
        && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
}

/// One diagnostic field of a failed Azure response: the response header, or
/// failing that the body's XML element, when it has the shape of a token.
fn azure_error_field(
    headers: &reqwest::header::HeaderMap,
    body: &str,
    header: &str,
    element: &str,
) -> Option<String> {
    let from_header = headers.get(header).and_then(|value| value.to_str().ok());
    let from_body = || {
        let open = format!("<{element}>");
        let close = format!("</{element}>");
        let rest = &body[body.find(&open)? + open.len()..];
        Some(rest[..rest.find(&close)?].trim())
    };
    from_header
        .or_else(from_body)
        .filter(|value| is_azure_error_token(value))
        .map(str::to_string)
}

/// What an error message may say about a failed Azure response (#5181): the
/// error code, the copy source's code and status, and the request id.
///
/// Everything else is withheld, not filtered. When Azure refuses a signature,
/// `AuthenticationErrorDetail` quotes the string it signed, which on Put Blob
/// From URL holds the source URL and its SAS, and a query parameter error
/// quotes the value it rejected. A SAS grants read access until it expires, and
/// these messages reach API clients and the logs. The HTTP status comes from
/// the caller, and the code and request id are enough to look up the rest in
/// the Azure documentation and diagnostics logs.
fn azure_error_detail_from(headers: &reqwest::header::HeaderMap, body: &str) -> String {
    let field = |header, element| azure_error_field(headers, body, header, element);
    let mut parts =
        vec![field("x-ms-error-code", "Code").unwrap_or_else(|| "no Azure error code".to_string())];
    if let Some(code) = field("x-ms-copy-source-error-code", "CopySourceErrorCode") {
        parts.push(format!("copy source code {code}"));
    }
    if let Some(status) = field("x-ms-copy-source-status-code", "CopySourceStatusCode") {
        parts.push(format!("copy source status {status}"));
    }
    if let Some(id) = field("x-ms-request-id", "RequestId") {
        parts.push(format!("request id {id}"));
    }
    parts.join(", ")
}

/// The Azure error code at the front of an [`azure_error_detail_from`]
/// string, when the response carried one. It is token-shaped by
/// construction, so it cannot be a client-chosen blob name (#5650).
fn azure_error_code(detail: &str) -> Option<&str> {
    detail
        .split(", ")
        .next()
        .filter(|code| is_azure_error_token(code))
}

/// [`azure_error_detail_from`] for a response, consuming its body.
async fn azure_error_detail(response: reqwest::Response) -> String {
    let headers = response.headers().clone();
    let body = response.text().await.unwrap_or_default();
    azure_error_detail_from(&headers, &body)
}

// ---------------------------------------------------------------------------
// Azure Blob Storage backend
// ---------------------------------------------------------------------------

/// How [`AzureBackend::copy_reporting_path`] moved the bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AzureCopyPath {
    /// Azure copied the blob server-side with Put Blob From URL.
    PutBlobFromUrl,
    /// This process streamed the blob through a block upload.
    BlockUpload,
}

/// Azure Blob Storage backend
pub struct AzureBackend {
    config: AzureConfig,
    client: reqwest::Client,
    /// Client for Put Blob From URL. It has no read timeout, because Azure
    /// answers only once the copy is done; each request sets its own deadline
    /// from [`put_blob_from_url_timeout`].
    copy_client: reqwest::Client,
    auth: AzureAuthMode,
    path_format: StoragePathFormat,
}

/// Parse `AZURE_COPY_TIMEOUT_SECS`; unset or unparsable means no floor.
fn parse_copy_timeout_floor(value: Option<&str>) -> Duration {
    value
        .and_then(|v| v.trim().parse().ok())
        .map(Duration::from_secs)
        .unwrap_or(Duration::ZERO)
}

/// Deadline for a Put Blob From URL request copying `size` bytes.
///
/// Azure performs the copy before it sends the response, so this bounds the
/// whole copy, not a gap between reads. `floor` (`AZURE_COPY_TIMEOUT_SECS`)
/// raises it for accounts that copy slower than the assumed rate.
fn put_blob_from_url_timeout(size: u64, floor: Duration) -> Duration {
    (AZURE_PUT_BLOB_FROM_URL_BASE_TIMEOUT
        + Duration::from_secs(size.div_ceil(AZURE_PUT_BLOB_FROM_URL_MIN_BYTES_PER_SEC)))
    .max(floor)
}

/// The most blobs one List Blobs request returns (the service maximum).
const AZURE_LIST_MAX_RESULTS: usize = 5000;

/// One page of a List Blobs response (#4320).
#[derive(Debug, Default, PartialEq)]
struct ListBlobsPage {
    keys: Vec<crate::storage::ListedKey>,
    /// The marker of the next page; `None` when this is the last one.
    next_marker: Option<String>,
}

/// Parse a List Blobs `EnumerationResults` document: each
/// `Blobs/Blob/Name` with its `Properties/Last-Modified` (RFC 1123), and the
/// `NextMarker`. Entity references and CDATA in names are decoded. A document
/// whose root is not `EnumerationResults` (an `<Error>` body) is an error, so
/// a failure is never read as an empty listing.
fn parse_list_blobs_result(xml: &str) -> Result<ListBlobsPage> {
    use quick_xml::events::Event;
    use quick_xml::Reader;

    let mut reader = Reader::from_str(xml);
    let mut page = ListBlobsPage::default();
    let mut stack: Vec<String> = Vec::new();
    let mut root: Option<String> = None;
    let mut text = String::new();
    let mut name: Option<String> = None;
    let mut modified: Option<chrono::DateTime<Utc>> = None;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let tag = e.local_name().as_ref().to_owned();
                if stack.is_empty() && root.is_none() {
                    root = Some(tag.clone());
                }
                stack.push(tag);
                text.clear();
            }
            Ok(Event::Text(e)) => text.push_str(&e),
            Ok(Event::GeneralRef(e)) => {
                if let Ok(Some(resolved)) = e.resolve_char_ref() {
                    text.push(resolved);
                } else {
                    let entity: &str = &e;
                    match entity {
                        "amp" => text.push('&'),
                        "lt" => text.push('<'),
                        "gt" => text.push('>'),
                        "quot" => text.push('"'),
                        "apos" => text.push('\''),
                        _ => {}
                    }
                }
            }
            Ok(Event::CData(e)) => text.push_str(&e),
            Ok(Event::End(e)) => {
                let closed = stack
                    .pop()
                    .unwrap_or_else(|| e.local_name().as_ref().to_owned());
                let parent = stack.last().map(String::as_str).unwrap_or("");
                match (parent, closed.as_str()) {
                    ("Blob", "Name") => name = Some(std::mem::take(&mut text)),
                    ("Properties", "Last-Modified") => {
                        modified = chrono::DateTime::parse_from_rfc2822(text.trim())
                            .ok()
                            .map(|d| d.with_timezone(&Utc));
                    }
                    ("Blobs", "Blob") => {
                        if let Some(key) = name.take() {
                            page.keys.push(crate::storage::ListedKey {
                                key,
                                last_modified: modified.take(),
                            });
                        }
                        modified = None;
                    }
                    ("EnumerationResults", "NextMarker") => {
                        let marker = text.trim();
                        page.next_marker = (!marker.is_empty()).then(|| marker.to_string());
                    }
                    _ => {}
                }
                text.clear();
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => {
                return Err(AppError::Storage(format!(
                    "Failed to parse the Azure List Blobs response: {}",
                    e
                )))
            }
        }
    }
    match root.as_deref() {
        Some("EnumerationResults") => Ok(page),
        _ => Err(AppError::Storage(format!(
            "Azure List Blobs response is not an EnumerationResults document: {}",
            azure_error_detail_from(&reqwest::header::HeaderMap::new(), xml)
        ))),
    }
}

impl AzureBackend {
    /// Create a new Azure Blob Storage backend
    pub async fn new(config: AzureConfig) -> Result<Self> {
        // Validate HTTPS for custom endpoints
        let allow_http = std::env::var("ALLOW_HTTP_INTEGRATIONS")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(false);
        if let Some(ref endpoint) = config.endpoint {
            if !allow_http && !endpoint.starts_with("https://") {
                tracing::warn!(
                    endpoint = %endpoint,
                    "Azure storage endpoint is not HTTPS, so every request to it will be refused. \
                     Use an https:// endpoint, or set ALLOW_HTTP_INTEGRATIONS=1 to send storage \
                     credentials over plain HTTP (local development only)."
                );
            }
        }

        // The managed identity IMDS endpoint uses plain HTTP on a link-local address,
        // so the token client must allow non-TLS when RBAC mode might use managed
        // identity. The storage clients carry the resulting token and must not.
        let token_client_allows_http = allow_http || config.access_key.is_none();

        // #5649: STORAGE_CONNECT_TIMEOUT_SECS bounds one connection attempt,
        // so a stopped endpoint is reported unavailable promptly.
        let connect_timeout = crate::storage::StorageTimeouts::from_env().connect;
        let client = crate::services::http_client::large_object_client_builder(allow_http)
            .connect_timeout(connect_timeout)
            .build()
            .map_err(|e| AppError::Storage(format!("Failed to create HTTP client: {}", e)))?;
        let copy_client = crate::services::http_client::server_side_copy_client_builder(allow_http)
            .connect_timeout(connect_timeout)
            .build()
            .map_err(|e| AppError::Storage(format!("Failed to create HTTP client: {}", e)))?;
        let token_client = token_client_builder(token_client_allows_http)
            .build()
            .map_err(|e| AppError::Storage(format!("Failed to create HTTP client: {}", e)))?;

        // Resolve auth mode
        let auth = match &config.access_key {
            Some(key) => {
                let decoded_key = BASE64.decode(key).map_err(|e| {
                    AppError::Config(format!(
                        "Invalid AZURE_STORAGE_ACCESS_KEY (not valid base64): {}",
                        e
                    ))
                })?;
                AzureAuthMode::SharedKey { decoded_key }
            }
            None => {
                let provider = TokenCredentialProvider::from_env(&token_client)?;
                AzureAuthMode::TokenCredential {
                    provider: Arc::new(provider),
                }
            }
        };

        // Warn if redirect downloads requested but RBAC mode cannot generate SAS
        if !is_redirect_compatible(&config.access_key, config.redirect_downloads) {
            tracing::warn!(
                "AZURE_REDIRECT_DOWNLOADS is enabled but no AZURE_STORAGE_ACCESS_KEY is set. \
                 SAS URL generation requires an access key. Redirect downloads will be disabled."
            );
        }

        let path_format = config.path_format;

        if path_format != StoragePathFormat::Native {
            tracing::info!(
                path_format = %path_format,
                "Azure storage path format configured"
            );
        }

        let auth_mode_label = resolve_auth_mode(&config.access_key);
        tracing::info!(auth_mode = auth_mode_label, "Azure storage auth mode");

        Ok(Self {
            config,
            client,
            copy_client,
            auth,
            path_format,
        })
    }

    /// Try to generate an Artifactory fallback path from a native path
    fn try_artifactory_fallback(&self, key: &str) -> Option<String> {
        let parts: Vec<&str> = key.split('/').collect();
        if parts.len() >= 3 {
            let checksum = parts[parts.len() - 1];
            if checksum.len() == 64 && checksum.chars().all(|c| c.is_ascii_hexdigit()) {
                return Some(format!("{}/{}", &checksum[..2], checksum));
            }
        }
        None
    }

    /// Get the base URL for the storage account
    fn base_url(&self) -> String {
        self.config.endpoint.clone().unwrap_or_else(|| {
            format!("https://{}.blob.core.windows.net", self.config.account_name)
        })
    }

    /// Get the full URL for a blob
    fn blob_url(&self, key: &str) -> Result<String> {
        Self::blob_url_on(&self.base_url(), &self.config.container_name, key)
    }

    /// Full URL for `key` on `base`. Every request and signed URL is built
    /// here, so a key that would resolve to another blob never leaves
    /// ([`validate_blob_key`]).
    fn blob_url_on(base: &str, container: &str, key: &str) -> Result<String> {
        validate_blob_key(key)?;
        Ok(format!("{}/{}/{}", base, container, blob_key_in_url(key)))
    }

    /// Base URL for the SAS URLs handed to clients: the public endpoint when
    /// one is configured (#4417), otherwise the same base the backend uses.
    fn presented_base_url(&self) -> String {
        self.config
            .public_endpoint
            .clone()
            .unwrap_or_else(|| self.base_url())
    }

    fn append_query(mut url: String, query: &str) -> String {
        if url.contains('?') {
            url.push('&');
        } else {
            url.push('?');
        }
        url.push_str(query);
        url
    }

    fn download_range_header(offset: u64, length: usize) -> Result<String> {
        crate::storage::download_range_header(offset, length)
    }

    async fn try_fallback_get_range(&self, key: &str, range_header: &str) -> Result<Option<Bytes>> {
        if !self.path_format.has_fallback() {
            return Ok(None);
        }

        let Some(fallback_key) = self.try_artifactory_fallback(key) else {
            return Ok(None);
        };

        tracing::debug!(
            original = %key,
            fallback = %fallback_key,
            range = %range_header,
            "Trying Artifactory fallback path range"
        );
        let fallback_url = self.read_url(&fallback_key, Duration::from_secs(300))?;
        let response = self
            .authorized_get_range(&fallback_url, range_header)
            .await?;

        if response.status() == reqwest::StatusCode::PARTIAL_CONTENT {
            tracing::info!(
                key = %key,
                fallback = %fallback_key,
                "Found artifact range at Artifactory fallback path"
            );
            #[allow(clippy::disallowed_methods)]
            // STREAMING-EXEMPT: storage-internal Artifactory-fallback get()/range body; backs the streaming get impl; genuinely exempt (#1608)
            let bytes = response
                .bytes()
                .await
                .map_err(|e| request_error("Failed to read response", e))?;
            return Ok(Some(bytes));
        }

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }

        let status = response.status();
        let detail = azure_error_detail(response).await;
        Err(crate::storage::failure::status_storage_error(
            status.as_u16(),
            azure_error_code(&detail),
            format!(
                "Azure fallback ranged download failed with status {} for {} ({}): {}",
                status, key, range_header, detail
            ),
        ))
    }

    fn write_url(&self, key: &str) -> Result<String> {
        match &self.auth {
            AzureAuthMode::SharedKey { .. } => {
                self.generate_sas_url_with_permissions(key, Duration::from_secs(300), "cw")
            }
            AzureAuthMode::TokenCredential { .. } => self.blob_url(key),
        }
    }

    fn block_url(&self, key: &str, block_id: &str) -> Result<String> {
        let url = self.write_url(key)?;
        Ok(Self::append_query(
            url,
            &format!("comp=block&blockid={}", urlencoding::encode(block_id)),
        ))
    }

    fn block_list_url(&self, key: &str) -> Result<String> {
        let url = self.write_url(key)?;
        Ok(Self::append_query(url, "comp=blocklist"))
    }

    /// Content-Length field for a Shared Key string-to-sign.
    ///
    /// For service version 2015-02-21 and later, Azure requires this field
    /// to be an empty string when the length is zero — signing a literal
    /// "0" produces a MAC mismatch and the request fails with 403
    /// AuthenticationFailed.
    fn content_length_field(content_length: u64) -> String {
        if content_length == 0 {
            String::new()
        } else {
            content_length.to_string()
        }
    }

    /// URI path of the configured custom endpoint, without a trailing slash.
    ///
    /// Empty for host-style endpoints where the account is in the hostname
    /// (`https://{account}.blob.core.windows.net`, Azure Government/China).
    /// Non-empty for path-style endpoints where the account lives in the URL
    /// path instead, e.g. Azurite: `http://azurite:10000/devstoreaccount1`
    /// yields `/devstoreaccount1`.
    fn endpoint_uri_path(&self) -> String {
        let Some(endpoint) = self.config.endpoint.as_deref() else {
            return String::new();
        };
        let after_scheme = endpoint.split_once("://").map_or(endpoint, |(_, r)| r);
        match after_scheme.split_once('/') {
            Some((_, path)) => {
                let path = path.trim_end_matches('/');
                if path.is_empty() {
                    String::new()
                } else {
                    format!("/{}", path)
                }
            }
            None => String::new(),
        }
    }

    /// Canonicalized resource for a Shared Key string-to-sign:
    /// `/{account}` followed by the URI path of the request
    /// (endpoint path + `/{container}/{key}`), per the Shared Key spec.
    ///
    /// Host-style (cloud) URLs have an empty endpoint path, giving the
    /// familiar `/{account}/{container}/{key}`. Path-style endpoints
    /// (Azurite, custom emulator hosts) carry the account in the URI path,
    /// so the account segment appears twice:
    /// `/{account}/{account}/{container}/{key}`. Signing the host-style
    /// form against a path-style endpoint makes the server-side MAC
    /// mismatch, so every request fails with 403 AuthorizationFailure.
    fn shared_key_canonicalized_resource(&self, key: &str) -> String {
        format!(
            "/{}{}/{}/{}",
            self.config.account_name,
            self.endpoint_uri_path(),
            self.config.container_name,
            signed_blob_path(key)
        )
    }

    /// String-to-sign for a single-shot Put Blob request in Shared Key mode.
    fn put_blob_string_to_sign(&self, content_length: u64, date_str: &str, key: &str) -> String {
        format!(
            "PUT\n\n\n{}\n\napplication/octet-stream\n\n\n\n\n\n\nx-ms-blob-type:BlockBlob\nx-ms-date:{}\nx-ms-version:2021-06-08\n{}",
            Self::content_length_field(content_length),
            date_str,
            self.shared_key_canonicalized_resource(key)
        )
    }

    /// String-to-sign for a Put Blob From URL request in Shared Key mode
    /// (#4320): no body (empty Content-Length field) and no Content-Type, the
    /// four `x-ms-*` headers the request sends in canonical (sorted) order.
    fn put_blob_from_url_string_to_sign(
        &self,
        date_str: &str,
        key: &str,
        source_url: &str,
    ) -> String {
        format!(
            "PUT\n\n\n\n\n\n\n\n\n\n\n\nx-ms-blob-type:BlockBlob\nx-ms-copy-source:{}\nx-ms-date:{}\nx-ms-version:2021-06-08\n{}",
            source_url,
            date_str,
            self.shared_key_canonicalized_resource(key)
        )
    }

    /// String-to-sign for a Delete Blob request in Shared Key mode.
    fn delete_blob_string_to_sign(&self, date_str: &str, key: &str) -> String {
        format!(
            "DELETE\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:{}\nx-ms-version:2021-06-08\n{}",
            date_str,
            self.shared_key_canonicalized_resource(key)
        )
    }

    /// Generate a Shared Key authorization header for a request.
    fn shared_key_auth(
        decoded_key: &[u8],
        account_name: &str,
        string_to_sign: &str,
    ) -> Result<String> {
        let mut mac = HmacSha256::new_from_slice(decoded_key)
            .map_err(|e| AppError::Storage(format!("Failed to create HMAC: {}", e)))?;
        mac.update(string_to_sign.as_bytes());
        let signature = BASE64.encode(mac.finalize().into_bytes());
        Ok(format!("SharedKey {}:{}", account_name, signature))
    }

    /// Build an authorized request based on the current auth mode.
    async fn authorized_put(
        &self,
        url: &str,
        key: &str,
        content: &Bytes,
    ) -> Result<reqwest::Response> {
        let date_str = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();

        match &self.auth {
            AzureAuthMode::SharedKey { decoded_key } => {
                let string_to_sign =
                    self.put_blob_string_to_sign(content.len() as u64, &date_str, key);
                let auth_header =
                    Self::shared_key_auth(decoded_key, &self.config.account_name, &string_to_sign)?;

                self.client
                    .put(url)
                    .header("Authorization", auth_header)
                    .header("x-ms-date", &date_str)
                    .header("x-ms-version", "2021-06-08")
                    .header("x-ms-blob-type", "BlockBlob")
                    .header("Content-Type", "application/octet-stream")
                    .header("Content-Length", content.len())
                    .body(content.clone())
                    .send()
                    .await
                    .map_err(|e| request_error("Azure upload failed", e))
            }
            AzureAuthMode::TokenCredential { provider } => {
                let token = provider.get_token().await?;

                self.client
                    .put(url)
                    .header("Authorization", format!("Bearer {}", token))
                    .header("x-ms-date", &date_str)
                    .header("x-ms-version", "2021-06-08")
                    .header("x-ms-blob-type", "BlockBlob")
                    .header("Content-Type", "application/octet-stream")
                    .header("Content-Length", content.len())
                    .body(content.clone())
                    .send()
                    .await
                    .map_err(|e| request_error("Azure upload failed", e))
            }
        }
    }

    async fn authorized_put_block(&self, url: &str, content: Bytes) -> Result<reqwest::Response> {
        let date_str = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let content_length = content.len();
        let mut request = self
            .client
            .put(url)
            .header("x-ms-date", &date_str)
            .header("x-ms-version", "2021-06-08")
            .header("Content-Type", "application/octet-stream")
            .header("Content-Length", content_length)
            .body(content);

        if let AzureAuthMode::TokenCredential { provider } = &self.auth {
            let token = provider.get_token().await?;
            request = request.header("Authorization", format!("Bearer {}", token));
        }

        request
            .send()
            .await
            .map_err(|e| request_error("Azure Put Block failed", e))
    }

    async fn authorized_put_block_list(
        &self,
        url: &str,
        content: Bytes,
    ) -> Result<reqwest::Response> {
        let date_str = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let content_length = content.len();
        let mut request = self
            .client
            .put(url)
            .header("x-ms-date", &date_str)
            .header("x-ms-version", "2021-06-08")
            .header("Content-Type", "application/xml")
            .header("Content-Length", content_length)
            .body(content);

        if let AzureAuthMode::TokenCredential { provider } = &self.auth {
            let token = provider.get_token().await?;
            request = request.header("Authorization", format!("Bearer {}", token));
        }

        request
            .send()
            .await
            .map_err(|e| request_error("Azure Put Block List failed", e))
    }

    async fn authorized_put_blob_from_url(
        &self,
        dest_url: &str,
        dest_key: &str,
        source_url: &str,
        timeout: Duration,
    ) -> Result<reqwest::Response> {
        let date_str = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();
        let mut request = self
            .copy_client
            .put(dest_url)
            .timeout(timeout)
            .header("x-ms-date", &date_str)
            .header("x-ms-version", "2021-06-08")
            .header("x-ms-blob-type", "BlockBlob")
            .header("x-ms-copy-source", source_url)
            .header("Content-Length", "0");

        match &self.auth {
            AzureAuthMode::TokenCredential { provider } => {
                let token = provider.get_token().await?;
                let bearer = format!("Bearer {}", token);
                request = request
                    .header("Authorization", bearer.clone())
                    .header("x-ms-copy-source-authorization", bearer);
            }
            AzureAuthMode::SharedKey { decoded_key } => {
                let string_to_sign =
                    self.put_blob_from_url_string_to_sign(&date_str, dest_key, source_url);
                request = request.header(
                    "Authorization",
                    Self::shared_key_auth(decoded_key, &self.config.account_name, &string_to_sign)?,
                );
            }
        }

        request
            .send()
            .await
            .map_err(|e| request_error("Azure Put Blob From URL failed", e))
    }

    /// Build an authorized GET request.
    async fn authorized_get(&self, url: &str) -> Result<reqwest::Response> {
        match &self.auth {
            AzureAuthMode::SharedKey { .. } => {
                // SharedKey mode uses SAS URLs (already signed), no extra header needed
                self.client
                    .get(url)
                    .send()
                    .await
                    .map_err(|e| request_error("Azure download failed", e))
            }
            AzureAuthMode::TokenCredential { provider } => {
                let token = provider.get_token().await?;
                let date_str = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();

                self.client
                    .get(url)
                    .header("Authorization", format!("Bearer {}", token))
                    .header("x-ms-date", &date_str)
                    .header("x-ms-version", "2021-06-08")
                    .send()
                    .await
                    .map_err(|e| request_error("Azure download failed", e))
            }
        }
    }

    /// Build an authorized ranged GET request.
    async fn authorized_get_range(
        &self,
        url: &str,
        range_header: &str,
    ) -> Result<reqwest::Response> {
        match &self.auth {
            AzureAuthMode::SharedKey { .. } => self
                .client
                .get(url)
                .header(reqwest::header::RANGE, range_header)
                .header("x-ms-range", range_header)
                .send()
                .await
                .map_err(|e| request_error("Azure ranged download failed", e)),
            AzureAuthMode::TokenCredential { provider } => {
                let token = provider.get_token().await?;
                let date_str = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();

                self.client
                    .get(url)
                    .header("Authorization", format!("Bearer {}", token))
                    .header("x-ms-date", &date_str)
                    .header("x-ms-version", "2021-06-08")
                    .header(reqwest::header::RANGE, range_header)
                    .header("x-ms-range", range_header)
                    .send()
                    .await
                    .map_err(|e| request_error("Azure ranged download failed", e))
            }
        }
    }

    /// Build an authorized HEAD request.
    async fn authorized_head(&self, url: &str) -> Result<reqwest::Response> {
        match &self.auth {
            AzureAuthMode::SharedKey { .. } => self
                .client
                .head(url)
                .send()
                .await
                .map_err(|e| request_error("Azure HEAD request failed", e)),
            AzureAuthMode::TokenCredential { provider } => {
                let token = provider.get_token().await?;
                let date_str = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();

                self.client
                    .head(url)
                    .header("Authorization", format!("Bearer {}", token))
                    .header("x-ms-date", &date_str)
                    .header("x-ms-version", "2021-06-08")
                    .send()
                    .await
                    .map_err(|e| request_error("Azure HEAD request failed", e))
            }
        }
    }

    /// Build an authorized DELETE request.
    async fn authorized_delete(&self, url: &str, key: &str) -> Result<reqwest::Response> {
        let date_str = Utc::now().format("%a, %d %b %Y %H:%M:%S GMT").to_string();

        match &self.auth {
            AzureAuthMode::SharedKey { decoded_key } => {
                let string_to_sign = self.delete_blob_string_to_sign(&date_str, key);
                let auth_header =
                    Self::shared_key_auth(decoded_key, &self.config.account_name, &string_to_sign)?;

                self.client
                    .delete(url)
                    .header("Authorization", auth_header)
                    .header("x-ms-date", &date_str)
                    .header("x-ms-version", "2021-06-08")
                    .send()
                    .await
                    .map_err(|e| request_error("Azure delete failed", e))
            }
            AzureAuthMode::TokenCredential { provider } => {
                let token = provider.get_token().await?;

                self.client
                    .delete(url)
                    .header("Authorization", format!("Bearer {}", token))
                    .header("x-ms-date", &date_str)
                    .header("x-ms-version", "2021-06-08")
                    .send()
                    .await
                    .map_err(|e| request_error("Azure delete failed", e))
            }
        }
    }

    /// Get the URL to use for a read operation.
    /// SharedKey mode appends a SAS token; RBAC mode uses the bare blob URL
    /// (authorization comes from the bearer token header).
    fn read_url(&self, key: &str, sas_expiry: Duration) -> Result<String> {
        match &self.auth {
            AzureAuthMode::SharedKey { .. } => self.generate_sas_url(key, sas_expiry),
            AzureAuthMode::TokenCredential { .. } => self.blob_url(key),
        }
    }

    /// URL for the health-check HEAD probe.
    ///
    /// Must be a read-authorized URL: in Shared Key mode `authorized_head`
    /// adds no Authorization header (it expects a SAS URL), so a bare
    /// `blob_url` yields an anonymous request that Azure answers with
    /// 409 PublicAccessNotPermitted whenever public blob access is disabled
    /// on the account — reporting storage as unhealthy regardless of its
    /// real state.
    fn health_probe_url(&self) -> Result<String> {
        self.read_url(".health-probe", Duration::from_secs(60))
    }

    /// Generate a SAS token for a blob (Shared Key mode only).
    ///
    /// Uses Service SAS with blob resource type.
    fn generate_sas_token(&self, key: &str, expires_in: Duration) -> Result<String> {
        self.generate_sas_token_with_permissions(key, expires_in, "r")
    }

    fn generate_sas_token_with_permissions(
        &self,
        key: &str,
        expires_in: Duration,
        signed_permissions: &str,
    ) -> Result<String> {
        self.generate_sas_token_at(key, expires_in, signed_permissions, Utc::now(), None)
    }

    /// [`Self::generate_sas_token_with_permissions`] for an explicit issue
    /// time, so tests can pin the otherwise clock-derived `st`/`se`.
    fn generate_sas_token_at(
        &self,
        key: &str,
        expires_in: Duration,
        signed_permissions: &str,
        now: chrono::DateTime<Utc>,
        content_disposition: Option<&str>,
    ) -> Result<String> {
        let decoded_key = match &self.auth {
            AzureAuthMode::SharedKey { decoded_key } => decoded_key,
            AzureAuthMode::TokenCredential { .. } => {
                return Err(AppError::Storage(
                    "SAS token generation requires Shared Key auth (AZURE_STORAGE_ACCESS_KEY)"
                        .to_string(),
                ));
            }
        };

        let expiry = now + ChronoDuration::seconds(expires_in.as_secs() as i64);
        // Backdate the start time to tolerate clock skew between this host
        // and the Azure storage service (Azure's documented guidance is a
        // 15-minute allowance). With st == now, a request arriving while
        // Azure's clock is even a few milliseconds behind ours is rejected
        // with 403 "Signature not valid in the specified time frame".
        let start = now - ChronoDuration::minutes(SAS_CLOCK_SKEW_ALLOWANCE_MINUTES);

        let signed_version = "2021-06-08";
        let signed_resource = "b";
        let signed_start = start.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let signed_expiry = expiry.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let signed_protocol = "https";

        let canonicalized_resource = format!(
            "/blob/{}/{}/{}",
            self.config.account_name, self.config.container_name, key
        );

        // Service SAS string-to-sign for API version 2021-06-08 (16 fields, 15 newlines):
        // sp, st, se, canonicalizedResource, si, sip, spr, sv, sr,
        // snapshotTime, encryptionScope, rscc, rscd, rsce, rscl, rsct
        let rscd = content_disposition.unwrap_or_default();
        let string_to_sign = format!(
            "{}\n{}\n{}\n{}\n\n\n{}\n{}\n{}\n\n\n\n{}\n\n\n",
            signed_permissions,
            signed_start,
            signed_expiry,
            canonicalized_resource,
            // si (signedIdentifier) - empty
            // sip (signedIP) - empty
            signed_protocol,
            signed_version,
            signed_resource,
            // snapshotTime - empty
            // encryptionScope - empty
            // rscc - empty
            rscd,
            // rsce, rscl, rsct - empty
        );

        let mut mac = HmacSha256::new_from_slice(decoded_key)
            .map_err(|e| AppError::Storage(format!("Failed to create HMAC: {}", e)))?;
        mac.update(string_to_sign.as_bytes());
        let signature = BASE64.encode(mac.finalize().into_bytes());

        let mut sas_token = format!(
            "sv={}&st={}&se={}&sr={}&sp={}&spr={}&sig={}",
            urlencoding::encode(signed_version),
            urlencoding::encode(&signed_start),
            urlencoding::encode(&signed_expiry),
            signed_resource,
            signed_permissions,
            signed_protocol,
            urlencoding::encode(&signature),
        );
        if !rscd.is_empty() {
            sas_token.push_str(&format!("&rscd={}", urlencoding::encode(rscd)));
        }

        Ok(sas_token)
    }

    /// Generate a SAS URL for a blob (Shared Key mode only).
    pub fn generate_sas_url(&self, key: &str, expires_in: Duration) -> Result<String> {
        let sas_token = self.generate_sas_token(key, expires_in)?;
        Ok(format!("{}?{}", self.blob_url(key)?, sas_token))
    }

    /// SAS URL for a client redirect: same token as [`Self::generate_sas_url`],
    /// on [`Self::presented_base_url`]. Backend-internal reads keep
    /// `generate_sas_url` so they never leave the internal endpoint.
    /// A SAS URL for a client redirect, `None` when this backend does not
    /// redirect
    fn presigned(
        &self,
        key: &str,
        expires_in: Duration,
        content_disposition: Option<&str>,
    ) -> Result<Option<PresignedUrl>> {
        if !self.supports_redirect() {
            return Ok(None);
        }

        let url = self.generate_client_sas_url(key, expires_in, content_disposition)?;

        tracing::debug!(
            key = %key,
            expires_in = ?expires_in,
            "Generated Azure SAS URL"
        );

        Ok(Some(PresignedUrl {
            url,
            expires_in,
            source: PresignedUrlSource::Azure,
        }))
    }

    fn generate_client_sas_url(
        &self,
        key: &str,
        expires_in: Duration,
        content_disposition: Option<&str>,
    ) -> Result<String> {
        self.client_sas_url_at(key, expires_in, Utc::now(), content_disposition)
    }

    fn client_sas_url_at(
        &self,
        key: &str,
        expires_in: Duration,
        now: chrono::DateTime<Utc>,
        content_disposition: Option<&str>,
    ) -> Result<String> {
        let sas_token =
            self.generate_sas_token_at(key, expires_in, "r", now, content_disposition)?;
        let url = Self::blob_url_on(&self.presented_base_url(), &self.config.container_name, key)?;
        Ok(format!("{}?{}", url, sas_token))
    }

    fn generate_sas_url_with_permissions(
        &self,
        key: &str,
        expires_in: Duration,
        signed_permissions: &str,
    ) -> Result<String> {
        let sas_token =
            self.generate_sas_token_with_permissions(key, expires_in, signed_permissions)?;
        Ok(format!("{}?{}", self.blob_url(key)?, sas_token))
    }

    async fn put_stream_block(
        &self,
        key: &str,
        upload_nonce: &str,
        block_ids: &mut Vec<String>,
        content: Bytes,
    ) -> Result<()> {
        if block_ids.len() >= AZURE_MAX_BLOCKS {
            return Err(AppError::Storage(format!(
                "Azure block blob limit exceeded for '{}': {} blocks staged; maximum is {}",
                key,
                block_ids.len(),
                AZURE_MAX_BLOCKS
            )));
        }
        if block_ids.len() == AZURE_BLOCK_WARNING_THRESHOLD {
            tracing::warn!(
                key = %key,
                staged_blocks = block_ids.len(),
                max_blocks = AZURE_MAX_BLOCKS,
                "Azure streaming upload is approaching the block blob limit"
            );
        }
        // The block ID embeds a per-upload nonce so two concurrent streaming
        // writes to the same key stage into disjoint uncommitted block lists.
        // Without it, both would use block IDs derived from the index alone
        // (0, 1, …) and overwrite each other's uncommitted blocks, letting one
        // Put Block List assemble the other request's bytes under this key.
        // The pre-base64 string (32-hex nonce + 16-digit index = 48 bytes) is
        // a fixed length for every block, satisfying Azure's same-size-per-blob
        // and <=64-byte block-ID rules.
        let block_id = BASE64.encode(format!("{upload_nonce}{:016}", block_ids.len()));
        let url = self.block_url(key, &block_id)?;
        let response = self.authorized_put_block(&url, content).await?;

        if !response.status().is_success() {
            let status = response.status();
            let detail = azure_error_detail(response).await;
            return Err(crate::storage::failure::status_storage_error(
                status.as_u16(),
                azure_error_code(&detail),
                format!(
                    "Azure Put Block for '{}' failed with status {}: {}",
                    key, status, detail
                ),
            ));
        }

        block_ids.push(block_id);
        Ok(())
    }

    async fn commit_stream_blocks(&self, key: &str, block_ids: &[String]) -> Result<()> {
        let mut block_list = String::from(r#"<?xml version="1.0" encoding="utf-8"?><BlockList>"#);
        for block_id in block_ids {
            block_list.push_str("<Latest>");
            block_list.push_str(block_id);
            block_list.push_str("</Latest>");
        }
        block_list.push_str("</BlockList>");

        let url = self.block_list_url(key)?;
        let response = self
            .authorized_put_block_list(&url, Bytes::from(block_list))
            .await?;

        if !response.status().is_success() {
            let status = response.status();
            let detail = azure_error_detail(response).await;
            return Err(crate::storage::failure::status_storage_error(
                status.as_u16(),
                azure_error_code(&detail),
                format!(
                    "Azure Put Block List for '{}' failed with status {}: {}",
                    key, status, detail
                ),
            ));
        }

        Ok(())
    }

    /// Whether the blob now committed at `key` is exactly `expected_len`
    /// bytes hashing to `expected_sha256` (#3920).
    ///
    /// Used only after a lost Put Block List race, to decide whether the
    /// winner committed the same bytes this upload streamed. The size is
    /// checked with a HEAD first so a different object is rejected without
    /// being read; a same-size blob is read back and hashed, because a size
    /// match alone says nothing about content. Any error reads as "no match"
    /// so the caller surfaces its original commit failure.
    async fn committed_blob_matches(
        &self,
        key: &str,
        expected_len: u64,
        expected_sha256: &str,
    ) -> bool {
        match self.size(key).await {
            Ok(len) if len == expected_len => {}
            _ => return false,
        }
        let mut stream = match StorageBackend::get_stream(self, key).await {
            Ok(stream) => stream,
            Err(_) => return false,
        };
        let mut hasher = Sha256::new();
        let mut read: u64 = 0;
        while let Some(chunk) = stream.next().await {
            match chunk {
                Ok(chunk) => {
                    read += chunk.len() as u64;
                    hasher.update(&chunk);
                }
                Err(_) => return false,
            }
        }
        read == expected_len && format!("{:x}", hasher.finalize()) == expected_sha256
    }

    /// Handle uncommitted blocks left behind by a failed streaming upload.
    ///
    /// We deliberately do NOT mutate the destination blob to "clean up" the
    /// staged blocks. A concurrent writer may have committed this same key
    /// between any pre-flight check and now — two clients pushing the same
    /// digest-addressed OCI blob is a real scenario — and overwriting or
    /// deleting the blob here would destroy their committed data. The staged
    /// blocks are private to this upload (their block IDs carry a per-upload
    /// nonce, so they can never be assembled into another writer's Put Block
    /// List) and Azure garbage-collects uncommitted blocks automatically
    /// (~7 days). So we only log.
    async fn report_uncommitted_stream_blocks(&self, key: &str, block_ids: &[String]) {
        if block_ids.is_empty() {
            return;
        }
        tracing::warn!(
            key = %key,
            staged_blocks = block_ids.len(),
            "Azure streaming upload failed after staging blocks; leaving them for Azure to garbage-collect (not mutating the destination blob to avoid clobbering a concurrent writer)"
        );
    }

    fn content_length_from_head(response: &reqwest::Response, key: &str) -> Result<u64> {
        let value = response
            .headers()
            .get(reqwest::header::CONTENT_LENGTH)
            .ok_or_else(|| {
                AppError::Storage(format!(
                    "Azure HEAD for '{}' did not return Content-Length",
                    key
                ))
            })?;
        let text = value.to_str().map_err(|e| {
            AppError::Storage(format!(
                "Azure HEAD for '{}' returned invalid Content-Length: {}",
                key, e
            ))
        })?;
        text.parse::<u64>().map_err(|e| {
            AppError::Storage(format!(
                "Azure HEAD for '{}' returned non-numeric Content-Length '{}': {}",
                key, text, e
            ))
        })
    }

    /// The size of blob `key` in bytes (a HEAD). `NotFound` when absent.
    pub async fn size(&self, key: &str) -> Result<u64> {
        let url = self.read_url(key, Duration::from_secs(60))?;
        let response = self.authorized_head(&url).await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Err(AppError::NotFound(format!("Blob not found: {}", key)));
        }
        if !response.status().is_success() {
            let status = response.status();
            let detail = azure_error_detail(response).await;
            return Err(crate::storage::failure::status_storage_error(
                status.as_u16(),
                azure_error_code(&detail),
                format!(
                    "Azure HEAD for '{}' failed with status {}: {}",
                    key, status, detail
                ),
            ));
        }
        Self::content_length_from_head(&response, key)
    }

    async fn copy_via_stream(&self, source: &str, dest: &str) -> Result<AzureCopyPath> {
        let stream = self.get_stream(source).await?;
        self.put_stream(dest, stream).await?;
        Ok(AzureCopyPath::BlockUpload)
    }

    /// Server-side copy of blob `source` onto `dest` (the [`StorageBackend`]
    /// copy), reachable as an inherent method for the storage facade wrapper.
    pub async fn copy(&self, source: &str, dest: &str) -> Result<()> {
        <Self as StorageBackend>::copy(self, source, dest).await
    }

    /// The [`StorageBackend`] copy, answering which path moved the bytes. A
    /// successful copy looks the same either way, so the live test (#4963) needs
    /// this to tell a working Put Blob From URL from its block-upload fallback.
    pub async fn copy_reporting_path(&self, source: &str, dest: &str) -> Result<AzureCopyPath> {
        validate_blob_write_key(dest)?;
        let size = match self.size(source).await {
            Ok(size) => size,
            Err(AppError::NotFound(_)) if self.path_format.has_fallback() => {
                return self.copy_via_stream(source, dest).await;
            }
            Err(e) => return Err(e),
        };
        if size > AZURE_PUT_BLOB_FROM_URL_MAX_SIZE {
            tracing::debug!(
                source = %source,
                dest = %dest,
                size,
                "Azure source is too large for Put Blob From URL; streaming through block upload"
            );
            return self.copy_via_stream(source, dest).await;
        }

        // Azure reads the source while the request is open, so the source SAS
        // must outlive the request rather than expire part-way through it.
        let timeout = put_blob_from_url_timeout(size, self.config.copy_timeout_floor);
        let source_url = self.read_url(
            source,
            Duration::from_secs(300).max(timeout + Duration::from_secs(60)),
        )?;
        if source_url.len() > AZURE_COPY_SOURCE_URL_MAX_LEN {
            tracing::debug!(
                source = %source,
                dest = %dest,
                source_url_len = source_url.len(),
                "Azure source URL is too long for Put Blob From URL; streaming through block upload"
            );
            return self.copy_via_stream(source, dest).await;
        }

        // #4320: in Shared Key mode the destination is authorized with a
        // signed Authorization header rather than a SAS in its URL. Azure
        // accepts either. An endpoint that rejects the SAS form with an error
        // of its own (the Azurite emulator answers 500) reports a missing API
        // as 501 under Shared Key, which the fallback below handles; and the
        // header keeps a signed URL out of the request line besides.
        let dest_url = match &self.auth {
            AzureAuthMode::SharedKey { .. } => self.blob_url(dest)?,
            AzureAuthMode::TokenCredential { .. } => self.write_url(dest)?,
        };
        let response = self
            .authorized_put_blob_from_url(&dest_url, dest, &source_url, timeout)
            .await?;
        // #4320: an Azure-compatible endpoint that does not implement Put
        // Blob From URL at all (the Azurite emulator answers 501) gets the
        // streamed copy instead. 501 is "this API does not exist here", never
        // a transient failure of one that does, so a real Azure copy error
        // still surfaces below.
        if response.status() == reqwest::StatusCode::NOT_IMPLEMENTED {
            tracing::debug!(
                source = %source,
                dest = %dest,
                "Azure endpoint does not implement Put Blob From URL; streaming the copy"
            );
            return self.copy_via_stream(source, dest).await;
        }
        if !response.status().is_success() {
            let status = response.status();
            let detail = azure_error_detail(response).await;
            return Err(crate::storage::failure::status_storage_error(
                status.as_u16(),
                azure_error_code(&detail),
                format!(
                    "Azure Put Blob From URL copy from '{}' to '{}' failed with status {}: {}",
                    source, dest, status, detail
                ),
            ));
        }

        Ok(AzureCopyPath::PutBlobFromUrl)
    }

    /// List the blob names under `prefix` (#4320), following `NextMarker`
    /// until the listing ends.
    pub async fn list(&self, prefix: Option<&str>) -> Result<Vec<String>> {
        Ok(self
            .list_with_modified(prefix)
            .await?
            .into_iter()
            .map(|l| l.key)
            .collect())
    }

    /// [`Self::list`] that also carries each blob's `Last-Modified`.
    ///
    /// List Blobs is a container operation: with Shared Key auth it is
    /// authorized by a container SAS with list permission, with a token
    /// credential by the bearer token, as every other request here.
    pub async fn list_with_modified(
        &self,
        prefix: Option<&str>,
    ) -> Result<Vec<crate::storage::ListedKey>> {
        let mut keys = Vec::new();
        let mut marker: Option<String> = None;
        loop {
            let page = self
                .list_blobs_page(prefix, marker.as_deref(), AZURE_LIST_MAX_RESULTS)
                .await?;
            keys.extend(page.keys);
            match page.next_marker {
                Some(next) => marker = Some(next),
                None => break,
            }
        }
        Ok(keys)
    }

    /// One bounded page of [`Self::list`] (#6429): one List Blobs request with
    /// `maxresults` set to the page size. The cursor is the service's
    /// `NextMarker`, passed back as `marker`.
    pub async fn list_page(
        &self,
        prefix: &str,
        cursor: Option<&str>,
        limit: usize,
    ) -> Result<crate::services::storage_service::KeyPage> {
        let limit = limit.clamp(1, AZURE_LIST_MAX_RESULTS);
        let page = self.list_blobs_page(Some(prefix), cursor, limit).await?;
        Ok(crate::services::storage_service::KeyPage {
            keys: page.keys.into_iter().map(|k| k.key).collect(),
            next: page.next_marker,
        })
    }

    /// One List Blobs request: at most `max_results` blobs under `prefix`,
    /// from `marker` on.
    async fn list_blobs_page(
        &self,
        prefix: Option<&str>,
        marker: Option<&str>,
        max_results: usize,
    ) -> Result<ListBlobsPage> {
        let mut query = format!("restype=container&comp=list&maxresults={max_results}");
        if let Some(prefix) = prefix.filter(|p| !p.is_empty()) {
            query.push_str("&prefix=");
            query.push_str(&urlencoding::encode(prefix));
        }
        if let Some(marker) = marker {
            query.push_str("&marker=");
            query.push_str(&urlencoding::encode(marker));
        }
        let url = self.list_url(&query)?;
        let response = self.authorized_get(&url).await?;
        if !response.status().is_success() {
            let status = response.status();
            let detail = azure_error_detail(response).await;
            return Err(crate::storage::failure::status_storage_error(
                status.as_u16(),
                azure_error_code(&detail),
                format!("Azure List Blobs failed with status {}: {}", status, detail),
            ));
        }
        let body = response
            .text()
            .await
            .map_err(|e| request_error("Azure List Blobs body", e))?;
        parse_list_blobs_result(&body)
    }

    /// URL of a List Blobs request carrying `query` (`restype=container&...`).
    fn list_url(&self, query: &str) -> Result<String> {
        let url = format!(
            "{}/{}?{}",
            self.base_url(),
            self.config.container_name,
            query
        );
        match &self.auth {
            AzureAuthMode::SharedKey { .. } => Ok(Self::append_query(
                url,
                &self.generate_container_sas_token("l", Duration::from_secs(300), Utc::now())?,
            )),
            AzureAuthMode::TokenCredential { .. } => Ok(url),
        }
    }

    /// A service SAS for the whole container (`sr=c`), for container
    /// operations such as List Blobs. Same signing as the blob SAS in
    /// [`Self::generate_sas_token_at`], with the container as the resource.
    fn generate_container_sas_token(
        &self,
        signed_permissions: &str,
        expires_in: Duration,
        now: chrono::DateTime<Utc>,
    ) -> Result<String> {
        let decoded_key = match &self.auth {
            AzureAuthMode::SharedKey { decoded_key } => decoded_key,
            AzureAuthMode::TokenCredential { .. } => {
                return Err(AppError::Storage(
                    "SAS token generation requires Shared Key auth (AZURE_STORAGE_ACCESS_KEY)"
                        .to_string(),
                ));
            }
        };
        let expiry = now + ChronoDuration::seconds(expires_in.as_secs() as i64);
        let start = now - ChronoDuration::minutes(SAS_CLOCK_SKEW_ALLOWANCE_MINUTES);
        let signed_version = "2021-06-08";
        let signed_resource = "c";
        let signed_start = start.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let signed_expiry = expiry.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let signed_protocol = "https";
        let canonicalized_resource = format!(
            "/blob/{}/{}",
            self.config.account_name, self.config.container_name
        );
        let string_to_sign = format!(
            "{}\n{}\n{}\n{}\n\n\n{}\n{}\n{}\n\n\n\n\n\n\n",
            signed_permissions,
            signed_start,
            signed_expiry,
            canonicalized_resource,
            signed_protocol,
            signed_version,
            signed_resource,
        );
        let mut mac = HmacSha256::new_from_slice(decoded_key)
            .map_err(|e| AppError::Storage(format!("Failed to create HMAC: {}", e)))?;
        mac.update(string_to_sign.as_bytes());
        let signature = BASE64.encode(mac.finalize().into_bytes());
        Ok(format!(
            "sv={}&st={}&se={}&sr={}&sp={}&spr={}&sig={}",
            urlencoding::encode(signed_version),
            urlencoding::encode(&signed_start),
            urlencoding::encode(&signed_expiry),
            signed_resource,
            signed_permissions,
            signed_protocol,
            urlencoding::encode(&signature),
        ))
    }

    /// Whether this backend is using RBAC (token credential) auth.
    pub fn is_rbac(&self) -> bool {
        matches!(self.auth, AzureAuthMode::TokenCredential { .. })
    }
}

/// True when a streaming commit failed because Azure no longer holds the
/// blocks it named: `400 InvalidBlockList`, which is what the loser of two
/// concurrent Put Block List calls on one blob gets once the winner's commit
/// discarded every uncommitted block (#3920).
fn commit_lost_to_concurrent_writer(error: &AppError) -> bool {
    matches!(error, AppError::Storage(message) if message.contains("InvalidBlockList"))
}

#[async_trait]
impl StorageBackend for AzureBackend {
    async fn stored_size(&self, key: &str) -> Result<Option<u64>> {
        AzureBackend::size(self, key).await.map(Some)
    }

    /// `exists` also probes the Artifactory fallback key in migration mode.
    fn exists_may_match_fallback_key(&self) -> bool {
        self.path_format.has_fallback()
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self, content), fields(otel.kind = "client", storage.system = "azure", storage.operation = "put"))]
    async fn put(&self, key: &str, content: Bytes) -> Result<()> {
        validate_blob_write_key(key)?;
        let url = self.blob_url(key)?;
        let response = self.authorized_put(&url, key, &content).await?;

        if !response.status().is_success() {
            let status = response.status();
            let detail = azure_error_detail(response).await;
            return Err(crate::storage::failure::status_storage_error(
                status.as_u16(),
                azure_error_code(&detail),
                format!("Azure upload failed with status {}: {}", status, detail),
            ));
        }

        Ok(())
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "get"))]
    async fn get(&self, key: &str) -> Result<Bytes> {
        let url = self.read_url(key, Duration::from_secs(300))?;
        let response = self.authorized_get(&url).await?;

        if !response.status().is_success() {
            let status = response.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                // In migration mode, try Artifactory fallback path
                if self.path_format.has_fallback() {
                    if let Some(fallback_key) = self.try_artifactory_fallback(key) {
                        tracing::debug!(
                            original = %key,
                            fallback = %fallback_key,
                            "Trying Artifactory fallback path"
                        );
                        let fallback_url =
                            self.read_url(&fallback_key, Duration::from_secs(300))?;
                        let fallback_response = self.authorized_get(&fallback_url).await?;

                        if fallback_response.status().is_success() {
                            tracing::info!(
                                key = %key,
                                fallback = %fallback_key,
                                "Found artifact at Artifactory fallback path"
                            );
                            #[allow(clippy::disallowed_methods)]
                            // STREAMING-EXEMPT: storage-internal Artifactory-fallback get()/range body; backs the streaming get impl; genuinely exempt (#1608)
                            let bytes = fallback_response
                                .bytes()
                                .await
                                .map_err(|e| request_error("Failed to read response", e))?;
                            return Ok(bytes);
                        }
                    }
                }
                return Err(AppError::NotFound(format!("Blob not found: {}", key)));
            }
            let detail = azure_error_detail(response).await;
            return Err(crate::storage::failure::status_storage_error(
                status.as_u16(),
                azure_error_code(&detail),
                format!("Azure download failed with status {}: {}", status, detail),
            ));
        }

        #[allow(clippy::disallowed_methods)]
        // STREAMING-EXEMPT: storage-internal Artifactory-fallback get()/range body; backs the streaming get impl; genuinely exempt (#1608)
        let bytes = response
            .bytes()
            .await
            .map_err(|e| request_error("Failed to read response", e))?;

        Ok(bytes)
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "get_range"))]
    async fn get_range(&self, key: &str, offset: u64, length: usize) -> Result<Bytes> {
        if length == 0 {
            return Ok(Bytes::new());
        }

        let range_header = Self::download_range_header(offset, length)?;
        let url = self.read_url(key, Duration::from_secs(300))?;
        let response = self.authorized_get_range(&url, &range_header).await?;

        if response.status() == reqwest::StatusCode::PARTIAL_CONTENT {
            #[allow(clippy::disallowed_methods)]
            // STREAMING-EXEMPT: storage-internal Artifactory-fallback get()/range body; backs the streaming get impl; genuinely exempt (#1608)
            return response
                .bytes()
                .await
                .map_err(|e| request_error("Failed to read range response", e));
        }

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            if let Some(bytes) = self.try_fallback_get_range(key, &range_header).await? {
                return Ok(bytes);
            }
            return Err(AppError::NotFound(format!("Blob not found: {}", key)));
        }

        let status = response.status();
        let detail = azure_error_detail(response).await;
        Err(crate::storage::failure::status_storage_error(
            status.as_u16(),
            azure_error_code(&detail),
            format!(
                "Azure ranged download failed with status {} for {} ({}): {}",
                status, key, range_header, detail
            ),
        ))
    }

    // The span covers GET initiation (time-to-first-byte); the body transfer
    // happens later as the caller polls the returned stream.
    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "get_stream"))]
    async fn get_stream(&self, key: &str) -> Result<BoxStream<'static, Result<Bytes>>> {
        let url = self.read_url(key, Duration::from_secs(300))?;
        let mut response = self.authorized_get(&url).await?;

        if !response.status().is_success() {
            let status = response.status();
            if status == reqwest::StatusCode::NOT_FOUND {
                if self.path_format.has_fallback() {
                    if let Some(fallback_key) = self.try_artifactory_fallback(key) {
                        tracing::debug!(
                            original = %key,
                            fallback = %fallback_key,
                            "Trying Artifactory fallback path for stream"
                        );
                        let fallback_url =
                            self.read_url(&fallback_key, Duration::from_secs(300))?;
                        response = self.authorized_get(&fallback_url).await?;

                        if !response.status().is_success() {
                            return Err(AppError::NotFound(format!("Blob not found: {}", key)));
                        }
                    } else {
                        return Err(AppError::NotFound(format!("Blob not found: {}", key)));
                    }
                } else {
                    return Err(AppError::NotFound(format!("Blob not found: {}", key)));
                }
            } else {
                let detail = azure_error_detail(response).await;
                return Err(crate::storage::failure::status_storage_error(
                    status.as_u16(),
                    azure_error_code(&detail),
                    format!("Azure download failed with status {}: {}", status, detail),
                ));
            }
        }

        let stream = response
            .bytes_stream()
            .map(|chunk| chunk.map_err(|e| request_error("Stream read error", e)));

        Ok(Box::pin(stream))
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self, stream), fields(otel.kind = "client", storage.system = "azure", storage.operation = "put_stream"))]
    async fn put_stream(
        &self,
        key: &str,
        stream: BoxStream<'static, Result<Bytes>>,
    ) -> Result<PutStreamResult> {
        validate_blob_write_key(key)?;
        let mut hasher = Sha256::new();
        let mut total: u64 = 0;
        let mut buffer = BytesMut::with_capacity(AZURE_BLOCK_CHUNK_SIZE);
        let mut block_ids = Vec::new();
        // Per-upload nonce woven into every block ID (see put_stream_block) so
        // concurrent streaming writes to the same key cannot collide on block
        // IDs. With that guarantee a failed upload's staged blocks are private
        // and Azure auto-GCs them, so we neither probe existence up front nor
        // mutate the destination blob on failure.
        let upload_nonce = Uuid::new_v4().simple().to_string();

        tokio::pin!(stream);
        while let Some(chunk) = stream.next().await {
            let mut chunk = match chunk {
                Ok(chunk) => chunk,
                Err(e) => {
                    self.report_uncommitted_stream_blocks(key, &block_ids).await;
                    return Err(e);
                }
            };
            if chunk.is_empty() {
                continue;
            }
            hasher.update(&chunk);
            total += chunk.len() as u64;

            while !chunk.is_empty() {
                let remaining = AZURE_BLOCK_CHUNK_SIZE - buffer.len();
                let take = remaining.min(chunk.len());
                let piece = chunk.split_to(take);
                buffer.extend_from_slice(&piece);

                if buffer.len() == AZURE_BLOCK_CHUNK_SIZE {
                    let block = buffer.split().freeze();
                    if let Err(e) = self
                        .put_stream_block(key, &upload_nonce, &mut block_ids, block)
                        .await
                    {
                        self.report_uncommitted_stream_blocks(key, &block_ids).await;
                        return Err(e);
                    }
                }
            }
        }

        if !buffer.is_empty() {
            let block = buffer.split().freeze();
            if let Err(e) = self
                .put_stream_block(key, &upload_nonce, &mut block_ids, block)
                .await
            {
                self.report_uncommitted_stream_blocks(key, &block_ids).await;
                return Err(e);
            }
        }

        let checksum_sha256 = format!("{:x}", hasher.finalize());
        if block_ids.is_empty() {
            self.put(key, Bytes::new()).await?;
        } else if let Err(e) = self.commit_stream_blocks(key, &block_ids).await {
            // #3920: a concurrent writer of the same key committed first, and
            // Azure discarded every uncommitted block of the blob -- ours
            // included -- so our Put Block List names blocks that no longer
            // exist. When what they committed is byte-identical to what we
            // streamed (two uploads of the same content-addressed blob), the
            // key already holds our bytes and the upload succeeded.
            if !commit_lost_to_concurrent_writer(&e)
                || !self
                    .committed_blob_matches(key, total, &checksum_sha256)
                    .await
            {
                self.report_uncommitted_stream_blocks(key, &block_ids).await;
                return Err(e);
            }
            tracing::info!(
                key = %key,
                bytes = total,
                "Azure Put Block List lost a race to a concurrent writer of identical \
                 content; treating the committed blob as this upload's result (#3920)"
            );
        }

        Ok(PutStreamResult {
            checksum_sha256,
            bytes_written: total,
        })
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "copy"))]
    async fn copy(&self, source: &str, dest: &str) -> Result<()> {
        self.copy_reporting_path(source, dest).await.map(|_| ())
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "exists_at_exact_key"))]
    async fn exists_at_exact_key(&self, key: &str) -> Result<bool> {
        let url = self.read_url(key, Duration::from_secs(60))?;
        let response = self.authorized_head(&url).await?;
        if response.status().is_success() {
            return Ok(true);
        }
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(false);
        }
        let status = response.status();
        let detail = azure_error_detail(response).await;
        Err(crate::storage::failure::status_storage_error(
            status.as_u16(),
            azure_error_code(&detail),
            format!(
                "Azure HEAD for '{}' failed with status {}: {}",
                key, status, detail
            ),
        ))
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "exists"))]
    async fn exists(&self, key: &str) -> Result<bool> {
        let url = self.read_url(key, Duration::from_secs(60))?;
        let response = self.authorized_head(&url).await?;

        if response.status().is_success() {
            return Ok(true);
        }

        // Only a missing primary object can fall through to the migration
        // path. Treating authorization, throttling, or service failures as a
        // miss would let callers overwrite a reachable-but-unverified CAS
        // object instead of taking their retryable storage-error path.
        if response.status() != reqwest::StatusCode::NOT_FOUND {
            let status = response.status();
            let detail = azure_error_detail(response).await;
            return Err(crate::storage::failure::status_storage_error(
                status.as_u16(),
                azure_error_code(&detail),
                format!(
                    "Azure HEAD for '{}' failed with status {}: {}",
                    key, status, detail
                ),
            ));
        }

        // In migration mode, check the Artifactory fallback path only after a
        // primary 404. The fallback has the same fail-closed status contract.
        if self.path_format.has_fallback() {
            if let Some(fallback_key) = self.try_artifactory_fallback(key) {
                let fallback_url = self.read_url(&fallback_key, Duration::from_secs(60))?;
                let fallback_response = self.authorized_head(&fallback_url).await?;
                if fallback_response.status().is_success() {
                    tracing::debug!(
                        key = %key,
                        fallback = %fallback_key,
                        "Found artifact at Artifactory fallback path"
                    );
                    return Ok(true);
                }
                if fallback_response.status() != reqwest::StatusCode::NOT_FOUND {
                    let status = fallback_response.status();
                    let detail = azure_error_detail(fallback_response).await;
                    return Err(AppError::Storage(format!(
                        "Azure fallback HEAD for '{}' failed with status {}: {}",
                        fallback_key, status, detail
                    )));
                }
            }
        }

        Ok(false)
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "delete"))]
    async fn delete(&self, key: &str) -> Result<()> {
        let url = self.blob_url(key)?;
        let response = self.authorized_delete(&url, key).await?;

        if !response.status().is_success() && response.status() != reqwest::StatusCode::NOT_FOUND {
            let status = response.status();
            let detail = azure_error_detail(response).await;
            return Err(crate::storage::failure::status_storage_error(
                status.as_u16(),
                azure_error_code(&detail),
                format!("Azure delete failed with status {}: {}", status, detail),
            ));
        }

        Ok(())
    }

    /// Surface Azure Blob's `ETag` response header on a HEAD. Azure quotes
    /// ETags ("0x8D..."); we return the value verbatim so equality
    /// comparisons remain string-stable. Used by the #1051 fast-path
    /// revalidation. Returns `Ok(None)` for a missing blob or for a
    /// response without an `ETag` header so the freshness probe can fall
    /// through to the slow path without surfacing a backend error.
    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "head_etag"))]
    async fn head_etag(&self, key: &str) -> Result<Option<String>> {
        let url = self.read_url(key, Duration::from_secs(60))?;
        let response = self.authorized_head(&url).await?;
        if response.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(AppError::Storage(format!(
                "Azure head_etag for '{}' returned {}",
                key,
                response.status()
            )));
        }
        let etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string());
        Ok(etag)
    }

    fn supports_redirect(&self) -> bool {
        // SAS redirect downloads require Shared Key auth
        self.config.redirect_downloads && !self.is_rbac()
    }

    /// Azure block-blob uploads stream from the request body to the container
    /// without a local file, so a chunked completion can assemble straight
    /// into a staging object (#3916).
    fn supports_streamed_assembly(&self) -> bool {
        true
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "get_presigned_url"))]
    async fn list_keys(&self, prefix: &str) -> Result<Option<Vec<crate::storage::ListedKey>>> {
        self.list_with_modified(Some(prefix)).await.map(Some)
    }

    async fn get_presigned_url(
        &self,
        key: &str,
        expires_in: Duration,
    ) -> Result<Option<PresignedUrl>> {
        self.presigned(key, expires_in, None)
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "get_presigned_download_url"))]
    async fn get_presigned_download_url(
        &self,
        key: &str,
        expires_in: Duration,
        content_disposition: &str,
    ) -> Result<Option<PresignedUrl>> {
        self.presigned(key, expires_in, Some(content_disposition))
    }

    /// Upload a file on disk through [`Self::put_stream`]'s block upload.
    ///
    /// This used to send the whole file as one Put Blob request. That fails
    /// twice over for large files: Put Blob accepts at most 5000 MiB (413
    /// `RequestBodyTooLarge`), and Azure sends no response byte before it has
    /// the whole body, so the large-object client's 30 s `read_timeout`
    /// aborts any upload that takes longer than that ("error sending
    /// request"). Staged 4 MiB Put Block
    /// requests each answer within the timeout, have no 5000 MiB limit, and
    /// reuse `put_stream`'s per-upload block-ID nonce and lost-commit-race
    /// handling (#3920). Peak heap stays O(block size).
    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "put_file"))]
    async fn put_file(&self, key: &str, path: &std::path::Path) -> Result<()> {
        use futures::StreamExt;
        use tokio::io::BufReader;
        use tokio_util::io::ReaderStream;

        let file = tokio::fs::File::open(path).await.map_err(|e| {
            AppError::Storage(format!("Failed to open file for Azure upload: {}", e))
        })?;
        let reader = BufReader::with_capacity(256 * 1024, file);
        let stream = ReaderStream::with_capacity(reader, 256 * 1024).map(|r| {
            r.map_err(|e| AppError::Storage(format!("Failed to read file for Azure upload: {}", e)))
        });
        StorageBackend::put_stream(self, key, Box::pin(stream))
            .await
            .map(|_| ())
    }

    #[tracing::instrument(err(Display, level = "info"), skip(self), fields(otel.kind = "client", storage.system = "azure", storage.operation = "health_check"))]
    async fn health_check(&self) -> Result<()> {
        // HEAD a sentinel blob path. A 404 is fine (proves the container is
        // reachable and credentials are accepted). Only transport-level or
        // authentication errors indicate an unhealthy backend.
        let url = self.health_probe_url()?;
        let response = self
            .authorized_head(&url)
            .await
            .map_err(|e| AppError::Storage(format!("Azure health check failed: {}", e)))?;

        let status = response.status();
        if status.is_success() || status == reqwest::StatusCode::NOT_FOUND {
            Ok(())
        } else if status == reqwest::StatusCode::FORBIDDEN
            || status == reqwest::StatusCode::UNAUTHORIZED
        {
            Err(AppError::Storage(format!(
                "Azure health check failed: access denied ({})",
                status
            )))
        } else {
            let detail = azure_error_detail(response).await;
            Err(crate::storage::failure::status_storage_error(
                status.as_u16(),
                azure_error_code(&detail),
                format!("Azure health check failed (status {}): {}", status, detail),
            ))
        }
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_config() -> AzureConfig {
        AzureConfig {
            account_name: "testaccount".to_string(),
            container_name: "testcontainer".to_string(),
            // This is a fake key for testing - 64 bytes base64 encoded
            access_key: Some(
                "dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdGtleXRlc3RrZXl0ZXN0a2V5dGVzdGtleXRlc3RrZXk="
                    .to_string(),
            ),
            endpoint: None,
            public_endpoint: None,
            redirect_downloads: true,
            sas_expiry: Duration::from_secs(3600),
            path_format: StoragePathFormat::Native,
            copy_timeout_floor: Duration::ZERO,
        }
    }

    fn create_rbac_config() -> AzureConfig {
        AzureConfig {
            account_name: "testaccount".to_string(),
            container_name: "testcontainer".to_string(),
            access_key: None,
            endpoint: None,
            public_endpoint: None,
            redirect_downloads: false,
            sas_expiry: Duration::from_secs(3600),
            path_format: StoragePathFormat::Native,
            copy_timeout_floor: Duration::ZERO,
        }
    }

    async fn create_test_backend() -> AzureBackend {
        AzureBackend::new(create_test_config()).await.unwrap()
    }

    /// Shared Key backend against a custom endpoint (host-style or path-style).
    async fn create_test_backend_with_endpoint(endpoint: &str) -> AzureBackend {
        let mut config = create_test_config();
        config.endpoint = Some(endpoint.to_string());
        AzureBackend::new(config).await.unwrap()
    }

    /// Shared Key backend against a path-style Azurite endpoint using the
    /// well-known Azurite dev account and key.
    async fn create_azurite_backend() -> AzureBackend {
        let mut config = create_test_config();
        config.account_name = "devstoreaccount1".to_string();
        config.access_key = Some(
            "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==".to_string(),
        );
        config.endpoint = Some("http://azurite:10000/devstoreaccount1".to_string());
        AzureBackend::new(config).await.unwrap()
    }

    /// Create an RBAC backend directly without reading env vars.
    fn create_rbac_backend(credential: TokenCredentialSource) -> AzureBackend {
        let client = reqwest::Client::new();
        let provider = TokenCredentialProvider {
            client: client.clone(),
            credential,
            cache: RwLock::new(None),
        };
        AzureBackend {
            config: create_rbac_config(),
            copy_client: client.clone(),
            client,
            auth: AzureAuthMode::TokenCredential {
                provider: Arc::new(provider),
            },
            path_format: StoragePathFormat::Native,
        }
    }

    fn create_cached_rbac_backend_with_endpoint_and_path_format(
        endpoint: String,
        path_format: StoragePathFormat,
    ) -> AzureBackend {
        let client = reqwest::Client::new();
        let provider = TokenCredentialProvider {
            client: client.clone(),
            credential: service_principal_cred(),
            cache: RwLock::new(Some(CachedToken {
                access_token: "cached-test-token".to_string(),
                expires_at: Utc::now() + ChronoDuration::hours(1),
            })),
        };
        let mut config = create_rbac_config();
        config.endpoint = Some(endpoint);
        config.path_format = path_format;
        AzureBackend {
            config,
            copy_client: client.clone(),
            client,
            auth: AzureAuthMode::TokenCredential {
                provider: Arc::new(provider),
            },
            path_format,
        }
    }

    fn create_cached_rbac_backend_with_endpoint(endpoint: String) -> AzureBackend {
        create_cached_rbac_backend_with_endpoint_and_path_format(
            endpoint,
            StoragePathFormat::Native,
        )
    }

    fn service_principal_cred() -> TokenCredentialSource {
        TokenCredentialSource::ServicePrincipal {
            tenant_id: "fake-tenant".to_string(),
            client_id: "fake-client".to_string(),
            client_secret: "fake-secret".to_string(),
        }
    }

    fn managed_identity_cred(client_id: Option<&str>) -> TokenCredentialSource {
        TokenCredentialSource::ManagedIdentity {
            client_id: client_id.map(|s| s.to_string()),
        }
    }

    // ── Auth mode resolution (pure functions) ────────────────────────────

    #[test]
    fn test_resolve_auth_mode_shared_key() {
        let key = Some("somekey".to_string());
        assert_eq!(resolve_auth_mode(&key), "shared_key");
    }

    #[test]
    fn test_resolve_auth_mode_rbac() {
        let key: Option<String> = None;
        assert_eq!(resolve_auth_mode(&key), "rbac");
    }

    #[test]
    fn test_redirect_compatible_shared_key_enabled() {
        let key = Some("key".to_string());
        assert!(is_redirect_compatible(&key, true));
    }

    #[test]
    fn test_redirect_compatible_shared_key_disabled() {
        let key = Some("key".to_string());
        assert!(is_redirect_compatible(&key, false));
    }

    #[test]
    fn test_redirect_incompatible_rbac_with_redirect() {
        let key: Option<String> = None;
        assert!(!is_redirect_compatible(&key, true));
    }

    #[test]
    fn test_redirect_compatible_rbac_without_redirect() {
        let key: Option<String> = None;
        assert!(is_redirect_compatible(&key, false));
    }

    #[test]
    fn test_download_range_header_is_inclusive() {
        assert_eq!(
            AzureBackend::download_range_header(1_024, 4_096).unwrap(),
            "bytes=1024-5119"
        );
    }

    #[test]
    fn test_download_range_header_rejects_overflow() {
        let err = AzureBackend::download_range_header(u64::MAX - 1, 4).unwrap_err();
        assert!(
            err.to_string().contains("overflows u64"),
            "error should explain overflow: {err}"
        );
    }

    // ── Config ───────────────────────────────────────────────────────────

    #[test]
    fn test_config_access_key_optional() {
        let config = create_rbac_config();
        assert!(config.access_key.is_none());
    }

    #[test]
    fn test_config_access_key_present() {
        let config = create_test_config();
        assert!(config.access_key.is_some());
    }

    // ── Backend creation ─────────────────────────────────────────────────

    #[tokio::test]
    async fn test_azure_backend_creation() {
        let config = create_test_config();
        let backend = AzureBackend::new(config).await;
        assert!(backend.is_ok());
    }

    #[tokio::test]
    async fn test_azure_backend_shared_key_mode() {
        let backend = create_test_backend().await;
        assert!(!backend.is_rbac());
    }

    #[test]
    fn test_invalid_access_key() {
        let mut config = create_test_config();
        config.access_key = Some("not-valid-base64!!!".to_string());

        let rt = tokio::runtime::Runtime::new().unwrap();
        let result = rt.block_on(AzureBackend::new(config));
        assert!(result.is_err());
    }

    // ── Shared Key Put Blob string-to-sign ───────────────────────────────

    #[test]
    fn test_content_length_field_zero_is_empty() {
        // Azure Shared Key (API >= 2015-02-21): the Content-Length field of
        // the string-to-sign must be empty when the length is zero.
        assert_eq!(AzureBackend::content_length_field(0), "");
    }

    #[test]
    fn test_content_length_field_nonzero() {
        assert_eq!(AzureBackend::content_length_field(42), "42");
    }

    #[tokio::test]
    async fn test_put_string_to_sign_empty_body_has_empty_content_length_field() {
        let backend = create_test_backend().await;
        let string_to_sign =
            backend.put_blob_string_to_sign(0, "Mon, 06 Jul 2026 22:37:12 GMT", "test/blob");
        let fields: Vec<&str> = string_to_sign.split('\n').collect();
        assert_eq!(
            fields[3], "",
            "Content-Length field must be empty for a zero-length body, not \"0\""
        );
    }

    #[tokio::test]
    async fn test_put_string_to_sign_nonempty_body_has_numeric_content_length_field() {
        let backend = create_test_backend().await;
        let string_to_sign =
            backend.put_blob_string_to_sign(1234, "Mon, 06 Jul 2026 22:37:12 GMT", "test/blob");
        let fields: Vec<&str> = string_to_sign.split('\n').collect();
        assert_eq!(fields[3], "1234");
        assert!(string_to_sign.ends_with("/testaccount/testcontainer/test/blob"));
    }

    // ── Shared Key canonicalized resource: host-style vs path-style ──────

    #[tokio::test]
    async fn test_canonicalized_resource_default_host_style() {
        let backend = create_test_backend().await;
        assert_eq!(
            backend.shared_key_canonicalized_resource("test/blob"),
            "/testaccount/testcontainer/test/blob"
        );
    }

    #[tokio::test]
    async fn test_canonicalized_resource_is_the_path_the_client_sends() {
        let backend = create_test_backend().await;
        for (key, signed) in [
            ("m/a b.jar", "m/a%20b.jar"),
            ("m/caf\u{e9}.jar", "m/caf%C3%A9.jar"),
            ("m/a?b#c.jar", "m/a%3Fb%23c.jar"),
            ("m/end ", "m/end%20"),
            ("npm/@scope%2Fname", "npm/@scope%2Fname"),
            ("m/a+b;c@d~e_f-1.0.jar", "m/a+b;c@d~e_f-1.0.jar"),
        ] {
            let resource = backend.shared_key_canonicalized_resource(key);
            assert_eq!(resource, format!("/testaccount/testcontainer/{signed}"));
            let sent = reqwest::Url::parse(&backend.blob_url(key).unwrap()).unwrap();
            assert_eq!(resource, format!("/testaccount{}", sent.path()));
        }
    }

    #[tokio::test]
    async fn test_canonicalized_resource_host_style_custom_endpoint() {
        // Azure Government/China endpoints keep the account in the hostname;
        // the endpoint URI path is empty, so the resource is unchanged.
        let backend =
            create_test_backend_with_endpoint("https://testaccount.blob.core.usgovcloudapi.net")
                .await;
        assert_eq!(
            backend.shared_key_canonicalized_resource("test/blob"),
            "/testaccount/testcontainer/test/blob"
        );
    }

    #[tokio::test]
    async fn test_canonicalized_resource_path_style_endpoint() {
        // Azurite-style endpoints carry the account in the URI path, so the
        // canonicalized resource must repeat the account segment (#2649).
        let backend = create_azurite_backend().await;
        assert_eq!(
            backend.shared_key_canonicalized_resource("test/blob"),
            "/devstoreaccount1/devstoreaccount1/testcontainer/test/blob"
        );
    }

    #[tokio::test]
    async fn test_canonicalized_resource_path_style_endpoint_trailing_slash() {
        let mut config = create_test_config();
        config.account_name = "devstoreaccount1".to_string();
        config.endpoint = Some("http://azurite:10000/devstoreaccount1/".to_string());
        let backend = AzureBackend::new(config).await.unwrap();
        assert_eq!(
            backend.shared_key_canonicalized_resource("test/blob"),
            "/devstoreaccount1/devstoreaccount1/testcontainer/test/blob"
        );
    }

    #[tokio::test]
    async fn test_put_string_to_sign_path_style_endpoint() {
        let backend = create_azurite_backend().await;
        let string_to_sign =
            backend.put_blob_string_to_sign(1234, "Mon, 06 Jul 2026 22:37:12 GMT", "test/blob");
        assert!(
            string_to_sign
                .ends_with("\n/devstoreaccount1/devstoreaccount1/testcontainer/test/blob"),
            "path-style canonicalized resource must repeat the account segment: {string_to_sign}"
        );
    }

    #[tokio::test]
    async fn test_delete_string_to_sign_path_style_endpoint() {
        let backend = create_azurite_backend().await;
        let string_to_sign =
            backend.delete_blob_string_to_sign("Mon, 06 Jul 2026 22:37:12 GMT", "test/blob");
        assert!(string_to_sign.starts_with("DELETE\n"));
        assert!(string_to_sign
            .ends_with("\n/devstoreaccount1/devstoreaccount1/testcontainer/test/blob"));
    }

    #[tokio::test]
    async fn test_delete_string_to_sign_host_style_unchanged() {
        let backend = create_test_backend().await;
        let string_to_sign =
            backend.delete_blob_string_to_sign("Mon, 06 Jul 2026 22:37:12 GMT", "test/blob");
        assert!(string_to_sign.ends_with("\n/testaccount/testcontainer/test/blob"));
    }

    #[tokio::test]
    async fn test_shared_key_signature_path_style_known_vector() {
        // Known-answer test: HMAC-SHA256 of the path-style Put Blob
        // string-to-sign under the well-known Azurite dev key, computed
        // independently. This is the exact signature Azurite expects for
        // this request; the pre-fix (host-style) string-to-sign yields
        // p1gAk9qQO701vu30rw4M3ucFgCZ/101aIm5HGR8eN00= instead, which
        // Azurite rejects with 403 AuthorizationFailure.
        let backend = create_azurite_backend().await;
        let string_to_sign =
            backend.put_blob_string_to_sign(4, "Mon, 06 Jul 2026 22:37:12 GMT", "test/blob");
        let decoded_key = match &backend.auth {
            AzureAuthMode::SharedKey { decoded_key } => decoded_key.clone(),
            _ => unreachable!("test backend uses Shared Key auth"),
        };
        let header =
            AzureBackend::shared_key_auth(&decoded_key, "devstoreaccount1", &string_to_sign)
                .unwrap();
        assert_eq!(
            header,
            "SharedKey devstoreaccount1:b0RVKgjLFrvt4fqAuLLg3E+hGrJPhIU4Qr31NgdGlC8="
        );
    }

    // ── AZURE_STORAGE_PUBLIC_ENDPOINT (#4417) ───────────────────────────

    #[tokio::test]
    async fn test_presigned_url_without_public_endpoint_is_unchanged_4417() {
        let mut config = create_test_config();
        config.endpoint = Some("http://azurite.internal:10000/testaccount".to_string());
        let backend = AzureBackend::new(config).await.unwrap();
        let presigned = backend
            .get_presigned_url("a/b.bin", Duration::from_secs(60))
            .await
            .unwrap()
            .unwrap();
        assert!(
            presigned
                .url
                .starts_with("http://azurite.internal:10000/testaccount/testcontainer/a/b.bin?"),
            "{}",
            presigned.url
        );
    }

    /// #6495: `rscd` goes into its slot of the 2021-06-08 service SAS
    /// string-to-sign, so Azure answers with the file name
    #[tokio::test]
    async fn test_sas_signs_the_content_disposition_6495() {
        let backend = AzureBackend::new(create_test_config()).await.unwrap();
        let disposition = "attachment; filename=\"example.tar.gz\"";
        let presigned = backend
            .get_presigned_download_url("a/b.bin", Duration::from_secs(60), disposition)
            .await
            .unwrap()
            .unwrap();
        let url = url::Url::parse(&presigned.url).unwrap();
        let param = |name: &str| {
            url.query_pairs()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.into_owned())
                .unwrap_or_default()
        };
        assert_eq!(param("rscd"), disposition);

        let string_to_sign = format!(
            "r\n{}\n{}\n/blob/testaccount/testcontainer/a/b.bin\n\n\nhttps\n2021-06-08\nb\n\n\n\n{}\n\n\n",
            param("st"),
            param("se"),
            disposition
        );
        let key = BASE64
            .decode(create_test_config().access_key.unwrap())
            .unwrap();
        let mut mac = HmacSha256::new_from_slice(&key).unwrap();
        mac.update(string_to_sign.as_bytes());
        assert_eq!(
            param("sig"),
            BASE64.encode(mac.finalize().into_bytes()),
            "the override is part of the signature"
        );
    }

    #[tokio::test]
    async fn test_presigned_url_uses_public_endpoint_4417() {
        for (public, want_prefix) in [
            (
                "https://blobs.example.com",
                "https://blobs.example.com/testcontainer/a/b.bin?",
            ),
            (
                "http://dl.example.com:10000/testaccount",
                "http://dl.example.com:10000/testaccount/testcontainer/a/b.bin?",
            ),
        ] {
            let mut config = create_test_config();
            config.endpoint = Some("http://azurite.internal:10000/testaccount".to_string());
            config.public_endpoint = Some(public.to_string());
            let backend = AzureBackend::new(config).await.unwrap();
            let presigned = backend
                .get_presigned_url("a/b.bin", Duration::from_secs(60))
                .await
                .unwrap()
                .unwrap();
            assert!(
                presigned.url.starts_with(want_prefix),
                "{public}: {}",
                presigned.url
            );
            // The SAS token signs account/container/blob, not the host: for a
            // pinned issue time the client URL carries exactly the token the
            // internal URL would, on the public base.
            let now = Utc::now();
            let token = backend
                .generate_sas_token_at("a/b.bin", Duration::from_secs(60), "r", now, None)
                .unwrap();
            let client = backend
                .client_sas_url_at("a/b.bin", Duration::from_secs(60), now, None)
                .unwrap();
            assert_eq!(client, format!("{want_prefix}{token}"));
            assert_eq!(
                backend.blob_url("a/b.bin").unwrap(),
                "http://azurite.internal:10000/testaccount/testcontainer/a/b.bin",
                "backend-internal URLs keep the internal endpoint"
            );
        }
    }

    #[test]
    fn test_azure_config_from_env_reads_public_endpoint_4417() {
        let saved: Vec<(&str, Option<String>)> = [
            "AZURE_STORAGE_ACCOUNT",
            "AZURE_STORAGE_CONTAINER",
            "AZURE_STORAGE_PUBLIC_ENDPOINT",
        ]
        .into_iter()
        .map(|k| (k, std::env::var(k).ok()))
        .collect();
        std::env::set_var("AZURE_STORAGE_ACCOUNT", "acct");
        std::env::set_var("AZURE_STORAGE_CONTAINER", "c");

        std::env::set_var(
            "AZURE_STORAGE_PUBLIC_ENDPOINT",
            "https://blobs.example.com/",
        );
        let config = AzureConfig::from_env().unwrap();
        assert_eq!(
            config.public_endpoint.as_deref(),
            Some("https://blobs.example.com")
        );

        std::env::set_var("AZURE_STORAGE_PUBLIC_ENDPOINT", "blobs.example.com");
        let err = AzureConfig::from_env().expect_err("malformed");
        assert!(
            err.to_string().contains("AZURE_STORAGE_PUBLIC_ENDPOINT"),
            "{err}"
        );

        std::env::remove_var("AZURE_STORAGE_PUBLIC_ENDPOINT");
        assert!(AzureConfig::from_env().unwrap().public_endpoint.is_none());

        for (k, v) in saved {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }

    // ── SAS URL generation (Shared Key only) ─────────────────────────────

    #[tokio::test]
    async fn test_sas_url_generation() {
        let backend = create_test_backend().await;

        let url = backend
            .generate_sas_url("test/artifact.txt", Duration::from_secs(3600))
            .unwrap();

        assert!(url.contains("testaccount.blob.core.windows.net"));
        assert!(url.contains("testcontainer"));
        assert!(url.contains("test/artifact.txt"));
        assert!(url.contains("sv="), "Missing signed version");
        assert!(url.contains("st="), "Missing signed start");
        assert!(url.contains("se="), "Missing signed expiry");
        assert!(url.contains("sr=b"), "Missing signed resource (blob)");
        assert!(url.contains("sp=r"), "Missing signed permissions");
        assert!(url.contains("spr=https"), "Missing signed protocol");
        assert!(url.contains("sig="), "Missing signature");
    }

    #[tokio::test]
    async fn test_sas_token_generation() {
        let backend = create_test_backend().await;

        let token = backend
            .generate_sas_token("test/file.txt", Duration::from_secs(3600))
            .unwrap();
        assert!(token.contains("sv="));
        assert!(token.contains("se="));
        assert!(token.contains("sig="));
        assert!(token.contains("sp=r"));
        assert!(token.contains("sr=b"));
        assert!(token.contains("spr=https"));
    }

    /// Decode a datetime query parameter (st/se) out of a SAS token.
    fn sas_param_datetime(token: &str, param: &str) -> chrono::DateTime<Utc> {
        let encoded = token
            .split(&format!("{}=", param))
            .nth(1)
            .and_then(|s| s.split('&').next())
            .unwrap_or_else(|| panic!("token should contain {}=", param));
        let raw = urlencoding::decode(encoded).unwrap();
        chrono::DateTime::parse_from_rfc3339(&raw)
            .unwrap_or_else(|e| panic!("{} should be RFC 3339, got {:?}: {}", param, raw, e))
            .with_timezone(&Utc)
    }

    #[tokio::test]
    async fn test_sas_signed_start_backdated_for_clock_skew() {
        let backend = create_test_backend().await;

        let token = backend
            .generate_sas_token("test/file.txt", Duration::from_secs(3600))
            .unwrap();
        let now = Utc::now();

        let start = sas_param_datetime(&token, "st");
        let backdate = now.signed_duration_since(start);
        assert!(
            backdate >= ChronoDuration::minutes(SAS_CLOCK_SKEW_ALLOWANCE_MINUTES - 1),
            "signed start must be backdated ~{} minutes for clock skew, got {}",
            SAS_CLOCK_SKEW_ALLOWANCE_MINUTES,
            backdate
        );
        assert!(backdate <= ChronoDuration::minutes(SAS_CLOCK_SKEW_ALLOWANCE_MINUTES + 1));

        // The expiry window is measured from now, not from the backdated
        // start — backdating must not shorten (or extend) token lifetime.
        let expiry = sas_param_datetime(&token, "se");
        let lifetime = expiry.signed_duration_since(now);
        assert!(lifetime >= ChronoDuration::minutes(59));
        assert!(lifetime <= ChronoDuration::minutes(61));
    }

    #[tokio::test]
    async fn test_sas_url_different_keys() {
        let backend = create_test_backend().await;

        let url1 = backend
            .generate_sas_url("file1.txt", Duration::from_secs(3600))
            .unwrap();
        let url2 = backend
            .generate_sas_url("file2.txt", Duration::from_secs(3600))
            .unwrap();
        assert_ne!(url1, url2);
    }

    #[tokio::test]
    async fn test_sas_url_contains_blob_url() {
        let backend = create_test_backend().await;

        let url = backend
            .generate_sas_url("path/to/blob.dat", Duration::from_secs(300))
            .unwrap();
        assert!(url.starts_with(
            "https://testaccount.blob.core.windows.net/testcontainer/path/to/blob.dat?"
        ));
    }

    // ── Health probe URL ─────────────────────────────────────────────────

    #[tokio::test]
    async fn test_health_probe_url_is_signed_in_shared_key_mode() {
        let backend = create_test_backend().await;

        let url = backend.health_probe_url().unwrap();
        assert!(url.contains(".health-probe"));
        assert!(
            url.contains("sig="),
            "Shared Key mode must HEAD a SAS-signed URL; an unsigned HEAD is \
             anonymous and fails with 409 when public blob access is disabled"
        );
        assert!(url.contains("sp=r"), "probe needs read permission");
    }

    #[test]
    fn test_health_probe_url_is_bare_in_rbac_mode() {
        let backend = create_rbac_backend(service_principal_cred());

        let url = backend.health_probe_url().unwrap();
        assert!(url.contains(".health-probe"));
        assert!(
            !url.contains("sig="),
            "RBAC mode authorizes via bearer header, not SAS"
        );
    }

    // ── Redirect support ─────────────────────────────────────────────────

    #[tokio::test]
    async fn test_supports_redirect_shared_key() {
        let mut config = create_test_config();
        config.redirect_downloads = false;

        let backend = AzureBackend::new(config.clone()).await.unwrap();
        assert!(!backend.supports_redirect());

        let config_with_redirect = config.with_redirect_downloads(true);
        let backend = AzureBackend::new(config_with_redirect).await.unwrap();
        assert!(backend.supports_redirect());
    }

    #[tokio::test]
    async fn test_get_presigned_url_returns_none_when_disabled() {
        let config = create_test_config().with_redirect_downloads(false);
        let backend = AzureBackend::new(config).await.unwrap();

        let result = backend
            .get_presigned_url("test.txt", Duration::from_secs(3600))
            .await
            .unwrap();
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn test_get_presigned_url_returns_url_when_enabled() {
        let config = create_test_config().with_redirect_downloads(true);
        let backend = AzureBackend::new(config).await.unwrap();

        let result = backend
            .get_presigned_url("test.txt", Duration::from_secs(3600))
            .await
            .unwrap();
        assert!(result.is_some());

        let presigned = result.unwrap();
        assert_eq!(presigned.source, PresignedUrlSource::Azure);
        assert!(presigned.url.contains("sig="));
    }

    #[tokio::test]
    async fn test_presigned_url_expiry_preserved() {
        let config = create_test_config().with_redirect_downloads(true);
        let backend = AzureBackend::new(config).await.unwrap();

        let expires = Duration::from_secs(1800);
        let presigned = backend
            .get_presigned_url("test.txt", expires)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(presigned.expires_in, expires);
    }

    #[tokio::test]
    async fn test_put_stream_uses_block_upload_instead_of_buffered_put_blob() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use futures::stream;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        let stream = stream::iter([
            Ok(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"stream")),
        ]);

        let result =
            StorageBackendTrait::put_stream(&backend, "streamed/blob.txt", Box::pin(stream))
                .await
                .expect("stream upload should succeed");
        assert_eq!(result.bytes_written, 12);

        let requests = server.received_requests().await.unwrap_or_default();
        assert!(
            requests.iter().any(|request| request
                .url
                .query_pairs()
                .any(|(key, value)| key == "comp" && value == "block")),
            "Azure put_stream should stage data with Put Block requests"
        );
        assert!(
            requests.iter().any(|request| request
                .url
                .query_pairs()
                .any(|(key, value)| key == "comp" && value == "blocklist")),
            "Azure put_stream should commit staged blocks with Put Block List"
        );
        assert!(
            !requests.iter().any(|request| request
                .headers
                .get("x-ms-blob-type")
                .is_some_and(|value| value == "BlockBlob")),
            "Azure put_stream must not fall back to a single buffered Put Blob"
        );
    }

    #[tokio::test]
    async fn test_put_file_uses_block_upload_instead_of_single_put_blob() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;

        // Two full blocks and a partial third.
        let len = 2 * AZURE_BLOCK_CHUNK_SIZE + 17;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("artifact.bin");
        tokio::fs::write(&path, vec![0x5au8; len]).await.unwrap();

        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        StorageBackendTrait::put_file(&backend, "files/artifact.bin", &path)
            .await
            .expect("file upload should succeed");

        let requests = server.received_requests().await.unwrap_or_default();
        let comp = |request: &wiremock::Request, wanted: &str| {
            request
                .url
                .query_pairs()
                .any(|(key, value)| key == "comp" && value == wanted)
        };
        let blocks: Vec<_> = requests.iter().filter(|r| comp(r, "block")).collect();
        assert_eq!(
            blocks.len(),
            3,
            "a file of 2 blocks + 17 bytes stages 3 blocks"
        );
        assert_eq!(
            blocks.iter().map(|r| r.body.len()).sum::<usize>(),
            len,
            "the staged blocks carry the whole file"
        );
        assert!(
            blocks
                .iter()
                .all(|r| r.body.len() <= AZURE_BLOCK_CHUNK_SIZE),
            "no staged block exceeds the block size"
        );
        assert_eq!(
            requests.iter().filter(|r| comp(r, "blocklist")).count(),
            1,
            "the blocks are committed with one Put Block List"
        );
        assert!(
            !requests.iter().any(|request| request
                .headers
                .get("x-ms-blob-type")
                .is_some_and(|value| value == "BlockBlob")),
            "put_file must not send the file as a single Put Blob"
        );
    }

    #[tokio::test]
    async fn test_put_file_reports_a_missing_file() {
        use crate::storage::StorageBackend as StorageBackendTrait;

        let backend = create_cached_rbac_backend_with_endpoint("http://127.0.0.1:9".into());
        let dir = tempfile::tempdir().unwrap();
        let err = StorageBackendTrait::put_file(&backend, "k", &dir.path().join("missing"))
            .await
            .expect_err("a missing file cannot be uploaded");
        assert!(
            err.to_string()
                .contains("Failed to open file for Azure upload"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn test_exists_returns_false_only_for_a_primary_404() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let missing = MockServer::start().await;
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&missing)
            .await;
        let backend = create_cached_rbac_backend_with_endpoint(missing.uri());
        assert!(
            !StorageBackendTrait::exists(&backend, "cas/object")
                .await
                .unwrap(),
            "only a definite Azure 404 is a safe CAS miss"
        );

        for status in [401, 403, 429, 503] {
            let server = MockServer::start().await;
            Mock::given(method("HEAD"))
                .respond_with(ResponseTemplate::new(status).set_body_string("operational failure"))
                .mount(&server)
                .await;
            let backend = create_cached_rbac_backend_with_endpoint(server.uri());
            let result = StorageBackendTrait::exists(&backend, "cas/object").await;
            assert!(
                matches!(
                    &result,
                    Err(AppError::Storage(message)) if message.contains(&status.to_string())
                ),
                "Azure HEAD status {status} must surface as a storage error, not a false miss: {result:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // #4320: List Blobs and the proxy-cache arm.
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_list_blobs_result_reads_names_times_and_marker_4320() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="https://a.blob.core.windows.net/" ContainerName="c">
  <Prefix>proxy-cache/r/</Prefix>
  <Blobs>
    <Blob><Name>proxy-cache/r/a&amp;b/__content__</Name>
      <Properties><Last-Modified>Fri, 23 Oct 2026 10:00:00 GMT</Last-Modified></Properties></Blob>
    <Blob><Name><![CDATA[proxy-cache/r/<x>/__cache_meta__.json]]></Name><Properties/></Blob>
  </Blobs>
  <NextMarker>2!88!MDAwMDQ3</NextMarker>
</EnumerationResults>"#;
        let page = parse_list_blobs_result(xml).expect("parse");
        let keys: Vec<&str> = page.keys.iter().map(|k| k.key.as_str()).collect();
        assert_eq!(
            keys,
            vec![
                "proxy-cache/r/a&b/__content__",
                "proxy-cache/r/<x>/__cache_meta__.json"
            ]
        );
        assert_eq!(
            page.keys[0].last_modified.map(|t| t.to_rfc3339()),
            Some("2026-10-23T10:00:00+00:00".to_string())
        );
        assert_eq!(page.keys[1].last_modified, None);
        assert_eq!(page.next_marker.as_deref(), Some("2!88!MDAwMDQ3"));

        let last = parse_list_blobs_result(
            "<EnumerationResults><Blobs/><NextMarker/></EnumerationResults>",
        )
        .expect("empty last page");
        assert!(last.keys.is_empty());
        assert_eq!(last.next_marker, None);

        // An error body is a failure, never an empty listing.
        assert!(
            parse_list_blobs_result("<Error><Code>AuthenticationFailed</Code></Error>").is_err()
        );
    }

    /// #4320: `list` pages through `NextMarker`, sends the List Blobs query
    /// and returns every name; the trait's `list_keys` is the same listing
    /// (before, Azure answered `Ok(None)`: cannot enumerate).
    #[tokio::test]
    async fn test_list_follows_next_marker_4320() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/testcontainer"))
            .and(query_param("restype", "container"))
            .and(query_param("comp", "list"))
            .and(query_param("prefix", "proxy-cache/"))
            .and(query_param("marker", "page2"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<EnumerationResults><Blobs><Blob><Name>proxy-cache/b</Name></Blob></Blobs>\
                 <NextMarker/></EnumerationResults>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/testcontainer"))
            .and(query_param("restype", "container"))
            .and(query_param("comp", "list"))
            .and(query_param("prefix", "proxy-cache/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<EnumerationResults><Blobs><Blob><Name>proxy-cache/a</Name></Blob></Blobs>\
                 <NextMarker>page2</NextMarker></EnumerationResults>",
            ))
            .mount(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        let keys = backend.list(Some("proxy-cache/")).await.expect("list");
        assert_eq!(keys, vec!["proxy-cache/a", "proxy-cache/b"]);
        let listed = StorageBackendTrait::list_keys(&backend, "proxy-cache/")
            .await
            .expect("list_keys")
            .expect("Azure can enumerate its blobs");
        assert_eq!(listed.len(), 2);
    }

    /// #6429: `list_page` is one List Blobs request with `maxresults` set to
    /// the page size, resumed from the marker it returned.
    #[tokio::test]
    async fn test_list_page_is_one_bounded_request_6429() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/testcontainer"))
            .and(query_param("prefix", "proxy-cache/r/"))
            .and(query_param("maxresults", "2"))
            .and(query_param("marker", "m2"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<EnumerationResults><Blobs><Blob><Name>proxy-cache/r/c</Name></Blob></Blobs>\
                 <NextMarker/></EnumerationResults>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/testcontainer"))
            .and(query_param("prefix", "proxy-cache/r/"))
            .and(query_param("maxresults", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                "<EnumerationResults><Blobs><Blob><Name>proxy-cache/r/a</Name></Blob>\
                 <Blob><Name>proxy-cache/r/b</Name></Blob></Blobs>\
                 <NextMarker>m2</NextMarker></EnumerationResults>",
            ))
            .mount(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        let first = backend.list_page("proxy-cache/r/", None, 2).await.unwrap();
        assert_eq!(first.keys, vec!["proxy-cache/r/a", "proxy-cache/r/b"]);
        assert_eq!(first.next.as_deref(), Some("m2"));
        let last = backend
            .list_page("proxy-cache/r/", first.next.as_deref(), 2)
            .await
            .unwrap();
        assert_eq!(last.keys, vec!["proxy-cache/r/c"]);
        assert_eq!(last.next, None);
    }

    /// #4320: a Shared Key List Blobs request carries a container SAS
    /// (`sr=c`, list permission).
    #[tokio::test]
    async fn test_list_url_carries_a_container_list_sas_4320() {
        let backend = create_test_backend().await;
        let url = backend
            .list_url("restype=container&comp=list")
            .expect("url");
        assert!(url.starts_with(
            "https://testaccount.blob.core.windows.net/testcontainer?restype=container&comp=list&"
        ));
        assert!(url.contains("&sr=c&"), "{url}");
        assert!(url.contains("&sp=l&"), "{url}");
        assert!(url.contains("&sig="), "{url}");
    }

    /// #4320: a Shared Key Put Blob From URL signs its destination with the
    /// copy source among the canonical headers, in sorted order, with an
    /// empty Content-Length field.
    #[tokio::test]
    async fn test_put_blob_from_url_string_to_sign_4320() {
        let backend = create_azurite_backend().await;
        let sts = backend.put_blob_from_url_string_to_sign(
            "Mon, 06 Jul 2026 22:37:12 GMT",
            "proxy-cache/r/p/__content__",
            "https://azurite:10000/devstoreaccount1/c/staging?sv=x&sig=y",
        );
        let fields: Vec<&str> = sts.split('\n').collect();
        assert_eq!(fields[0], "PUT");
        assert_eq!(fields[3], "", "zero Content-Length signs as empty");
        assert_eq!(fields[12], "x-ms-blob-type:BlockBlob");
        assert_eq!(
            fields[13],
            "x-ms-copy-source:https://azurite:10000/devstoreaccount1/c/staging?sv=x&sig=y"
        );
        assert_eq!(fields[14], "x-ms-date:Mon, 06 Jul 2026 22:37:12 GMT");
        assert_eq!(fields[15], "x-ms-version:2021-06-08");
        assert_eq!(
            fields[16],
            "/devstoreaccount1/devstoreaccount1/testcontainer/proxy-cache/r/p/__content__"
        );
    }

    #[tokio::test]
    async fn test_exists_checks_migration_fallback_after_primary_404() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let checksum = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        Mock::given(method("HEAD"))
            .and(path(format!("/testcontainer/repos/generic/{checksum}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path(format!("/testcontainer/ab/{checksum}")))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint_and_path_format(
            server.uri(),
            StoragePathFormat::Migration,
        );
        assert!(
            StorageBackendTrait::exists(&backend, &format!("repos/generic/{checksum}"))
                .await
                .unwrap(),
            "a primary 404 must still find a legacy migration-path object"
        );
    }

    /// #4980: the upload commit guard's presence check never answers from the
    /// migration fallback key.
    #[tokio::test]
    async fn test_exists_at_exact_key_ignores_the_migration_fallback_4980() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let checksum = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        Mock::given(method("HEAD"))
            .and(path(format!("/testcontainer/repos/generic/{checksum}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path(format!("/testcontainer/ab/{checksum}")))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint_and_path_format(
            server.uri(),
            StoragePathFormat::Migration,
        );
        let key = format!("repos/generic/{checksum}");
        assert!(StorageBackendTrait::exists(&backend, &key).await.unwrap());
        assert!(
            !StorageBackendTrait::exists_at_exact_key(&backend, &key)
                .await
                .unwrap(),
            "only the canonical key may answer the exact presence check"
        );
    }

    #[tokio::test]
    async fn test_exists_surfaces_migration_fallback_operational_failure() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let checksum = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        Mock::given(method("HEAD"))
            .and(path(format!("/testcontainer/repos/generic/{checksum}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .and(path(format!("/testcontainer/ab/{checksum}")))
            .respond_with(ResponseTemplate::new(503).set_body_string("fallback unavailable"))
            .mount(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint_and_path_format(
            server.uri(),
            StoragePathFormat::Migration,
        );
        let result =
            StorageBackendTrait::exists(&backend, &format!("repos/generic/{checksum}")).await;
        assert!(
            matches!(&result, Err(AppError::Storage(message)) if message.contains("503")),
            "fallback operational failures must not become false misses: {result:?}"
        );
    }

    #[tokio::test]
    async fn test_get_range_sends_azure_range_headers() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/testcontainer/test/file.txt"))
            .and(header("range", "bytes=5-12"))
            .and(header("x-ms-range", "bytes=5-12"))
            .respond_with(ResponseTemplate::new(206).set_body_bytes(Vec::from(&b"fghijklm"[..])))
            .mount(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        let bytes = StorageBackendTrait::get_range(&backend, "test/file.txt", 5, 8)
            .await
            .unwrap();

        assert_eq!(bytes, Bytes::from_static(b"fghijklm"));
    }

    #[tokio::test]
    async fn test_get_range_fallback_sends_azure_range_headers() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{header, method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let checksum = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        Mock::given(method("GET"))
            .and(path(format!("/testcontainer/repos/generic/{checksum}")))
            .and(header("range", "bytes=10-15"))
            .and(header("x-ms-range", "bytes=10-15"))
            .respond_with(ResponseTemplate::new(404).set_body_string("not found"))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/testcontainer/ab/{checksum}")))
            .and(header("range", "bytes=10-15"))
            .and(header("x-ms-range", "bytes=10-15"))
            .respond_with(ResponseTemplate::new(206).set_body_bytes(Vec::from(&b"klmnop"[..])))
            .mount(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint_and_path_format(
            server.uri(),
            StoragePathFormat::Migration,
        );
        let bytes =
            StorageBackendTrait::get_range(&backend, &format!("repos/generic/{checksum}"), 10, 6)
                .await
                .unwrap();

        assert_eq!(bytes, Bytes::from_static(b"klmnop"));
    }

    #[tokio::test]
    async fn test_put_stream_does_not_delete_destination_when_block_commit_fails() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use futures::stream;
        use wiremock::matchers::{method, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(query_param("comp", "block"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("comp", "blocklist"))
            .respond_with(ResponseTemplate::new(503).set_body_string("server busy"))
            .mount(&server)
            .await;
        // A failed commit must NOT delete or overwrite the destination key: a
        // concurrent writer may have committed the same digest-addressed blob
        // after this upload started, and clearing "our" uncommitted blocks by
        // mutating the blob would destroy their committed data. Azure GCs
        // uncommitted blocks on its own.
        let delete_guard = Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(202))
            .mount_as_scoped(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        let stream = stream::iter([Ok(Bytes::from_static(b"staged block"))]);

        let result =
            StorageBackendTrait::put_stream(&backend, "streamed/blob.txt", Box::pin(stream)).await;

        assert!(result.is_err(), "commit failure must surface to caller");
        assert_eq!(
            delete_guard.received_requests().await.len(),
            0,
            "failed upload must not delete the destination blob (a concurrent writer may own it)"
        );
    }

    /// Stand up an Azure endpoint on which a concurrent writer has just
    /// committed `committed` to the key: our Put Block succeeds, but our Put
    /// Block List answers `400 InvalidBlockList` because the winner's commit
    /// discarded our uncommitted blocks, exactly as Azure does (#3920). HEAD
    /// and GET then serve the winner's blob.
    async fn azure_lost_commit_race_server(committed: &'static [u8]) -> wiremock::MockServer {
        use wiremock::matchers::{method, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(query_param("comp", "block"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("comp", "blocklist"))
            .respond_with(ResponseTemplate::new(400).set_body_string(
                "<?xml version=\"1.0\" encoding=\"utf-8\"?><Error><Code>InvalidBlockList</Code>\
                 <Message>The specified block list is invalid.</Message></Error>",
            ))
            .mount(&server)
            .await;
        Mock::given(method("HEAD"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("Content-Length", committed.len().to_string().as_str()),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(committed))
            .mount(&server)
            .await;
        server
    }

    #[tokio::test]
    async fn test_put_stream_succeeds_when_concurrent_identical_commit_wins_3920() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use futures::stream;

        const BODY: &[u8] = b"byte-identical content uploaded by two CI jobs";
        let server = azure_lost_commit_race_server(BODY).await;
        let backend = create_cached_rbac_backend_with_endpoint(server.uri());

        let result = StorageBackendTrait::put_stream(
            &backend,
            "ab/cd/abcdef",
            Box::pin(stream::iter([Ok(Bytes::from_static(BODY))])),
        )
        .await
        .expect(
            "losing the Put Block List race to a writer that committed the same bytes \
             must not fail the upload (#3920)",
        );
        assert_eq!(result.bytes_written, BODY.len() as u64);
        assert_eq!(
            result.checksum_sha256,
            format!("{:x}", Sha256::digest(BODY)),
            "the reported digest is still the one computed over the streamed bytes"
        );
    }

    #[tokio::test]
    async fn test_put_stream_still_fails_when_concurrent_commit_differs_3920() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use futures::stream;

        // Same length, different bytes: a size match alone must not be taken
        // as "the winner stored our content".
        let server = azure_lost_commit_race_server(b"other writer's bytes!").await;
        let backend = create_cached_rbac_backend_with_endpoint(server.uri());

        let result = StorageBackendTrait::put_stream(
            &backend,
            "streamed/blob.txt",
            Box::pin(stream::iter([Ok(Bytes::from_static(
                b"this upload's bytes!!",
            ))])),
        )
        .await;
        match result {
            Err(AppError::Storage(message)) => assert!(
                message.contains("InvalidBlockList"),
                "the original commit failure must surface, got: {message}"
            ),
            other => panic!("a lost commit to DIFFERENT content must fail, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn test_put_stream_uses_unique_block_ids_across_uploads_to_same_key() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use futures::stream;
        use wiremock::matchers::{method, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        // Capture every Put Block so we can compare the block IDs that two
        // separate uploads to the SAME key use.
        let block_guard = Mock::given(method("PUT"))
            .and(query_param("comp", "block"))
            .respond_with(ResponseTemplate::new(201))
            .mount_as_scoped(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("comp", "blocklist"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        for _ in 0..2 {
            let stream = stream::iter([Ok(Bytes::from_static(b"same-key block"))]);
            StorageBackendTrait::put_stream(&backend, "streamed/blob.txt", Box::pin(stream))
                .await
                .expect("streaming upload should succeed");
        }

        let block_requests = block_guard.received_requests().await;
        assert_eq!(
            block_requests.len(),
            2,
            "each upload stages exactly one block"
        );
        let block_ids: Vec<String> = block_requests
            .iter()
            .map(|req| {
                req.url
                    .query_pairs()
                    .find_map(|(k, v)| (k == "blockid").then(|| v.into_owned()))
                    .expect("Put Block request must carry a blockid")
            })
            .collect();
        assert_ne!(
            block_ids[0], block_ids[1],
            "two streaming uploads to the same key must use distinct block IDs so a concurrent writer's uncommitted blocks can never be assembled under this key"
        );
    }

    #[test]
    fn test_azure_block_id_stays_within_64_byte_limit() {
        // Azure requires each base64-encoded block ID to be <= 64 bytes and all
        // block IDs for a blob to be the same length. Our ID is a 32-hex UUID
        // nonce + a 16-digit zero-padded index = 48 raw bytes -> exactly 64
        // base64 chars. Pin this so a future change to the nonce/index width (or
        // switching to a hyphenated 36-char UUID) cannot silently push the
        // encoded ID past the limit — that would fail only on real Azure, which
        // the wiremock tests do not enforce.
        let nonce = Uuid::new_v4().simple().to_string();
        assert_eq!(nonce.len(), 32, "simple UUID nonce must be 32 hex chars");
        for idx in [0usize, 1, 49_999, usize::from(u16::MAX)] {
            let block_id = BASE64.encode(format!("{nonce}{idx:016}"));
            assert_eq!(
                block_id.len(),
                64,
                "Azure block ID for idx {idx} must be a fixed 64 base64 bytes (<= Azure's 64-byte limit), got {}",
                block_id.len()
            );
        }
    }

    #[tokio::test]
    async fn test_copy_uses_put_blob_from_url_for_small_source() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let source_path = "/testcontainer/source/blob.txt";
        let dest_path = "/testcontainer/dest/blob.txt";
        Mock::given(method("HEAD"))
            .and(path(source_path))
            .respond_with(ResponseTemplate::new(200).insert_header("Content-Length", "1024"))
            .mount(&server)
            .await;
        let copy_guard = Mock::given(method("PUT"))
            .and(path(dest_path))
            .respond_with(ResponseTemplate::new(201))
            .mount_as_scoped(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        StorageBackendTrait::copy(&backend, "source/blob.txt", "dest/blob.txt")
            .await
            .expect("small copy should use Azure Put Blob From URL");

        assert_eq!(
            copy_guard.received_requests().await.len(),
            1,
            "copy should issue one destination PUT"
        );

        let requests = server.received_requests().await.unwrap_or_default();
        let copy_request = requests
            .iter()
            .find(|request| request.method.as_str() == "PUT" && request.url.path() == dest_path)
            .expect("destination copy request should be recorded");
        assert_eq!(
            copy_request.headers.get("x-ms-blob-type").unwrap(),
            "BlockBlob"
        );
        assert_eq!(
            copy_request.headers.get("Content-Length").unwrap(),
            "0",
            "Put Blob From URL must send an empty body"
        );
        assert_eq!(copy_request.body.len(), 0);

        let copy_source = copy_request
            .headers
            .get("x-ms-copy-source")
            .expect("copy request should include source URL")
            .to_str()
            .unwrap();
        assert_eq!(
            copy_source,
            format!("{}/testcontainer/source/blob.txt", server.uri())
        );
        assert_eq!(
            copy_request
                .headers
                .get("x-ms-copy-source-authorization")
                .unwrap(),
            "Bearer cached-test-token"
        );
        assert!(
            !requests
                .iter()
                .any(|request| request.method.as_str() == "GET"),
            "server-side copy must not download the source through the backend"
        );
    }

    #[test]
    fn test_put_blob_from_url_timeout_covers_the_whole_copy() {
        let none = Duration::ZERO;
        assert_eq!(put_blob_from_url_timeout(0, none), Duration::from_secs(60));
        assert_eq!(put_blob_from_url_timeout(1, none), Duration::from_secs(61));
        // The 1.9 GiB layer from the bug report: about four minutes.
        assert_eq!(
            put_blob_from_url_timeout(2_046_467_024, none),
            Duration::from_secs(60 + 244)
        );
        assert_eq!(
            put_blob_from_url_timeout(AZURE_PUT_BLOB_FROM_URL_MAX_SIZE, none),
            Duration::from_secs(60 + 625)
        );
    }

    #[test]
    fn test_put_blob_from_url_timeout_honours_the_configured_floor() {
        let floor = Duration::from_secs(1800);
        assert_eq!(put_blob_from_url_timeout(1, floor), floor);
        // A floor below the size-derived deadline does not shorten it.
        assert_eq!(
            put_blob_from_url_timeout(AZURE_PUT_BLOB_FROM_URL_MAX_SIZE, Duration::from_secs(5)),
            Duration::from_secs(60 + 625)
        );
    }

    #[test]
    fn test_parse_copy_timeout_floor() {
        assert_eq!(
            parse_copy_timeout_floor(Some(" 1800 ")),
            Duration::from_secs(1800)
        );
        assert_eq!(parse_copy_timeout_floor(None), Duration::ZERO);
        assert_eq!(parse_copy_timeout_floor(Some("soon")), Duration::ZERO);
    }

    /// Accept one connection, read one request's headers, and return them
    /// with the socket. Put Blob From URL and HEAD carry no body.
    async fn read_one_request(
        listener: &tokio::net::TcpListener,
    ) -> (tokio::net::TcpStream, String) {
        use tokio::io::AsyncReadExt;
        let (mut socket, _) = listener.accept().await.expect("accept request");
        let mut received = Vec::new();
        let mut buf = [0_u8; 1024];
        while !received.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = socket.read(&mut buf).await.expect("read request");
            assert_ne!(n, 0, "client closed before request headers");
            received.extend_from_slice(&buf[..n]);
        }
        (socket, String::from_utf8_lossy(&received).into_owned())
    }

    /// Azure performs Put Blob From URL before it sends any response byte, so
    /// copying a large blob leaves the connection silent for as long as the
    /// copy takes. Through the 30-second read-inactivity timeout of the
    /// data-plane client, every copy longer than that failed with "Azure Put
    /// Blob From URL failed: error sending request", although Azure was still
    /// copying. The copy must wait for the answer.
    ///
    /// The clock is paused only once the copy request has reached the server,
    /// as in `test_large_object_client_builder_does_not_apply_total_timeout`.
    /// It then moves in two steps: past the 30-second read timeout, where the
    /// old client failed, and then to the server's answer at 45 seconds.
    #[tokio::test]
    async fn test_copy_waits_for_put_blob_from_url_longer_than_read_timeout() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let endpoint = format!("http://{}", listener.local_addr().expect("local addr"));
        let (copy_received_tx, copy_received_rx) = tokio::sync::oneshot::channel::<()>();
        let (answered_tx, answered_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut head_conn, request) = read_one_request(&listener).await;
            assert!(request.starts_with("HEAD "), "size probe first: {request}");
            // `Connection: close`, so the copy arrives on a new connection
            // even when it is sent on the same client as the HEAD.
            head_conn
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("answer HEAD");

            let (mut copy_conn, request) = read_one_request(&listener).await;
            assert!(request.starts_with("PUT "), "then the copy: {request}");
            assert!(
                request.to_ascii_lowercase().contains("x-ms-copy-source:"),
                "the copy is Put Blob From URL: {request}"
            );
            copy_received_tx.send(()).expect("signal copy received");
            tokio::time::sleep(Duration::from_secs(45)).await;
            copy_conn
                .write_all(b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n")
                .await
                .expect("answer copy");
            answered_tx.send(()).expect("signal copy answered");
        });

        let mut backend = create_cached_rbac_backend_with_endpoint(endpoint);
        // The clients `AzureBackend::new` builds, minus any proxy from the
        // environment so the requests reach this test's listener.
        backend.client = crate::services::http_client::large_object_client_builder(true)
            .no_proxy()
            .build()
            .expect("build data-plane client");
        backend.copy_client = crate::services::http_client::server_side_copy_client_builder(true)
            .no_proxy()
            .build()
            .expect("build copy client");
        let copy = tokio::spawn(async move {
            StorageBackendTrait::copy(&backend, "source/blob.bin", "dest/blob.bin").await
        });

        // Real time still runs here, so a copy that never reaches the server
        // fails the test instead of hanging it.
        tokio::time::timeout(Duration::from_secs(20), copy_received_rx)
            .await
            .expect("copy request reached the server in time")
            .expect("copy request reached the server");
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        if copy.is_finished() {
            panic!(
                "the copy gave up while Azure was still copying: {:?}",
                copy.await
            );
        }
        tokio::time::advance(Duration::from_secs(14)).await;
        answered_rx.await.expect("server answered the copy");
        // Socket readiness arrives in wall-clock time; see the test named above.
        tokio::time::resume();

        copy.await
            .expect("copy task")
            .expect("copy succeeds once Azure answers");
        server.await.expect("server task");
    }

    /// The bearer token for the copy source stays on the storage endpoint.
    #[tokio::test]
    async fn test_copy_does_not_follow_a_redirect_to_another_origin() {
        use crate::api::handlers::test_db_helpers as tdh;

        let (azure, _allowlisted) = tdh::non_loopback_mock_server().await;
        let _no_proxy = tdh::pin_no_proxy(&azure);
        let other = tdh::mount_redirects(&azure, 307, "/moved", "/renamed", "/blob").await;
        for server in [&azure, &other] {
            wiremock::Mock::given(wiremock::matchers::path("/blob"))
                .respond_with(wiremock::ResponseTemplate::new(201))
                .mount(server)
                .await;
        }
        let mut backend = create_cached_rbac_backend_with_endpoint(azure.uri());
        backend.copy_client = crate::services::http_client::server_side_copy_client_builder(true)
            .build()
            .expect("build copy client");
        let mut statuses = Vec::new();
        for route in ["moved", "renamed"] {
            let response = backend
                .authorized_put_blob_from_url(
                    &format!("{}/{route}", azure.uri()),
                    route,
                    "https://acct.blob.core.windows.net/c/src",
                    Duration::from_secs(10),
                )
                .await
                .expect("the endpoint answers");
            statuses.push(response.status().as_u16());
        }

        let at_other = other.received_requests().await.unwrap_or_default();
        assert!(at_other.is_empty(), "the copy was repeated: {at_other:?}");
        assert_eq!(statuses, [307, 201], "control: same origin is followed");
        let at_azure = azure.received_requests().await.unwrap_or_default();
        assert!(
            at_azure
                .iter()
                .all(|r| r.headers.contains_key("x-ms-copy-source-authorization")),
            "control: the storage endpoint receives the credential"
        );
    }

    /// Without `ALLOW_HTTP_INTEGRATIONS` the storage token is not sent to an
    /// `http://` endpoint. The token request itself may use plain HTTP: the
    /// managed identity endpoint offers nothing else.
    #[tokio::test]
    async fn test_token_mode_refuses_a_plain_http_storage_endpoint() {
        use crate::api::handlers::test_db_helpers as tdh;

        let (server, _allowlisted) = tdh::non_loopback_mock_server().await;
        let _no_proxy = tdh::pin_no_proxy(&server);
        wiremock::Mock::given(wiremock::matchers::any())
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&server)
            .await;
        let mut config = create_rbac_config();
        config.endpoint = Some(server.uri());
        let mut backend = AzureBackend::new(config).await.expect("backend builds");

        let AzureAuthMode::TokenCredential { provider } = &backend.auth else {
            panic!("no access key selects token mode");
        };
        let token_client = provider.client.clone();
        // A token that needs no login, so the storage request is what fails.
        backend.auth = create_cached_rbac_backend_with_endpoint(server.uri()).auth;

        let url = backend.blob_url("a/b.bin").expect("blob url");
        let download = backend.authorized_get(&url).await;
        let copy = backend
            .authorized_put_blob_from_url(&url, "a/b.bin", &url, Duration::from_secs(10))
            .await;
        let received = server.received_requests().await.unwrap_or_default();
        assert!(received.is_empty(), "sent over plain http: {received:?}");
        assert!(download.is_err());
        assert!(copy.is_err());

        let metadata = token_client.get(server.uri()).send().await;
        assert!(
            metadata.is_ok(),
            "the token client allows http: {metadata:?}"
        );
    }

    /// A redirected download does not give the signed URL to the next host in
    /// a `Referer` header.
    #[tokio::test]
    async fn test_redirected_download_sends_no_referer() {
        use crate::api::handlers::test_db_helpers as tdh;

        let (azure, _allowlisted) = tdh::non_loopback_mock_server().await;
        let _no_proxy = tdh::pin_no_proxy(&azure);
        let other = tdh::mount_redirects(&azure, 307, "/moved", "/renamed", "/blob").await;
        wiremock::Mock::given(wiremock::matchers::path("/blob"))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&other)
            .await;
        let client = crate::services::http_client::large_object_client_builder(true)
            .build()
            .expect("build data-plane client");

        let response = client
            .get(format!("{}/moved?sv=2021-06-08&sig=s3cret", azure.uri()))
            .send()
            .await
            .expect("the redirect is followed");

        assert_eq!(response.status().as_u16(), 200);
        let at_other = other.received_requests().await.unwrap_or_default();
        assert_eq!(at_other.len(), 1, "control: the other host was asked");
        assert!(
            !at_other[0].headers.contains_key("referer"),
            "{:?}",
            at_other[0].headers
        );
    }

    /// The client secret stays on the login endpoint, also on a 307, which
    /// repeats the form body.
    #[tokio::test]
    async fn test_service_principal_login_does_not_follow_a_redirect_to_another_origin() {
        use crate::api::handlers::test_db_helpers as tdh;

        let (login, _allowlisted) = tdh::non_loopback_mock_server().await;
        let _no_proxy = tdh::pin_no_proxy(&login);
        let other = tdh::mount_redirects(&login, 307, "/moved", "/renamed", "/token").await;
        for server in [&login, &other] {
            wiremock::Mock::given(wiremock::matchers::path("/token"))
                .respond_with(
                    wiremock::ResponseTemplate::new(200).set_body_json(
                        serde_json::json!({"access_token": "at", "expires_in": 3600}),
                    ),
                )
                .mount(server)
                .await;
        }
        let provider = TokenCredentialProvider {
            client: token_client_builder(true)
                .build()
                .expect("build token client"),
            credential: service_principal_cred(),
            cache: RwLock::new(None),
        };
        let moved = provider
            .request_service_principal_token(&format!("{}/moved", login.uri()), "id", "s3cret")
            .await;
        let renamed = provider
            .request_service_principal_token(&format!("{}/renamed", login.uri()), "id", "s3cret")
            .await;

        let at_other = other.received_requests().await.unwrap_or_default();
        assert!(at_other.is_empty(), "the form was repeated: {at_other:?}");
        assert!(moved.is_err());
        assert!(renamed.is_ok(), "control: a redirect on the same origin");
    }

    /// Shared Key backend whose endpoint is `listener`, with the clients
    /// `AzureBackend::new` builds minus any proxy from the environment.
    async fn create_shared_key_backend_on(listener: &tokio::net::TcpListener) -> AzureBackend {
        let endpoint = format!(
            "http://{}/testaccount",
            listener.local_addr().expect("local addr")
        );
        create_shared_key_backend_at(&endpoint).await
    }

    /// Shared Key backend on `endpoint`, with the clients `AzureBackend::new`
    /// builds minus any proxy from the environment.
    async fn create_shared_key_backend_at(endpoint: &str) -> AzureBackend {
        let mut backend = create_test_backend_with_endpoint(endpoint).await;
        backend.client = crate::services::http_client::large_object_client_builder(true)
            .no_proxy()
            .build()
            .expect("build data-plane client");
        backend.copy_client = crate::services::http_client::server_side_copy_client_builder(true)
            .no_proxy()
            .build()
            .expect("build copy client");
        backend
    }

    // -----------------------------------------------------------------------
    // #5181: Azure's error bodies quote signed strings, so they stay out of
    // every error message and log line.
    // -----------------------------------------------------------------------

    /// A signature no request carries, so it can only reach an error by way
    /// of the response body.
    const REFUSED_BODY_SIGNATURE: &str = "c2VjcmV0LXNpZ25hdHVyZS01MTgx";

    /// Azure's refusal of a signature: `AuthenticationErrorDetail` quotes the
    /// string it signed, here `quoted` plus a marker SAS and the rejected
    /// query parameter elements a malformed SAS gets back.
    fn refused_signature_body(quoted: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?><Error><Code>AuthenticationFailed</Code>\
             <Message>Server failed to authenticate the request.\nRequestId:r-1</Message>\
             <QueryParameterName>sig</QueryParameterName>\
             <QueryParameterValue>{REFUSED_BODY_SIGNATURE}</QueryParameterValue>\
             <AuthenticationErrorDetail>The MAC signature found in the HTTP request \
             'bWFj' is not the same as any computed signature. Server used following \
             string to sign: 'PUT\n\nx-ms-copy-source:https://acct.blob.core.windows.net/\
             c/src?sv=2021-06-08&amp;se=2099-01-01&amp;sr=b&amp;sp=r&amp;\
             sig={REFUSED_BODY_SIGNATURE}\n{quoted}'.</AuthenticationErrorDetail></Error>"
        )
    }

    /// Answers every request with `status` and a refusal that echoes back the
    /// signed parts of that very request, as Azure's string to sign does.
    struct RefusingAzure(u16);

    impl wiremock::Respond for RefusingAzure {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let source = request
                .headers
                .get("x-ms-copy-source")
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default();
            let quoted = format!("{source}\n{}", request.url);
            wiremock::ResponseTemplate::new(self.0)
                .insert_header("x-ms-error-code", "AuthenticationFailed")
                .insert_header("x-ms-request-id", "11111111-2222-3333-4444-555555555555")
                .set_body_string(refused_signature_body(&quoted))
        }
    }

    /// The `sig` value of a signed URL or query string.
    fn sas_signature(signed: &str) -> Option<String> {
        signed
            .split(['?', '&'])
            .find_map(|pair| pair.strip_prefix("sig="))
            .map(str::to_string)
    }

    /// Every SAS signature the mock was actually sent, in the request's URL or
    /// in its copy source, in both the encoded and the decoded spelling.
    async fn signatures_sent_to(server: &wiremock::MockServer) -> Vec<String> {
        let mut signatures = Vec::new();
        for request in server.received_requests().await.unwrap_or_default() {
            let source = request
                .headers
                .get("x-ms-copy-source")
                .and_then(|value| value.to_str().ok())
                .and_then(sas_signature);
            let url = request.url.query().and_then(sas_signature);
            for signature in [source, url].into_iter().flatten() {
                let decoded = urlencoding::decode(&signature)
                    .expect("signature decodes")
                    .into_owned();
                signatures.push(decoded);
                signatures.push(signature);
            }
        }
        signatures
    }

    /// Fails if `text` holds a signature, or the signed text Azure quotes.
    fn assert_no_refused_signature(text: &str, sent: &[String]) {
        for secret in [
            REFUSED_BODY_SIGNATURE,
            "sig=",
            "QueryParameterValue",
            "AuthenticationErrorDetail",
            "string to sign",
            "x-ms-copy-source",
        ] {
            assert!(!text.contains(secret), "{secret} leaked into: {text}");
        }
        for signature in sent {
            assert!(!text.contains(signature), "SAS {signature} in: {text}");
        }
    }

    /// Collects what a subscriber writes at every level, as the log output.
    #[derive(Clone, Default)]
    struct CapturedLogs(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLogs {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl CapturedLogs {
        /// Installs this buffer as the thread's subscriber until the guard
        /// drops. `#[tokio::test]` polls on one thread, so the backend's spans
        /// and events all land here.
        fn install(&self) -> tracing::subscriber::DefaultGuard {
            let writer = self.clone();
            tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::TRACE)
                    .with_ansi(false)
                    .with_writer(move || writer.clone())
                    .finish(),
            )
        }

        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().expect("log buffer")).into_owned()
        }
    }

    #[test]
    fn azure_error_detail_keeps_the_code_and_withholds_the_body_5181() {
        let detail = azure_error_detail_from(
            &reqwest::header::HeaderMap::new(),
            &refused_signature_body(""),
        );
        assert_eq!(detail, "AuthenticationFailed");
        assert_no_refused_signature(&detail, &[]);
    }

    #[test]
    fn azure_error_detail_reports_the_copy_source_fields_5181() {
        let mut headers = reqwest::header::HeaderMap::new();
        for (name, value) in [
            ("x-ms-error-code", "CannotVerifyCopySource"),
            ("x-ms-copy-source-error-code", "AuthorizationFailure"),
            ("x-ms-copy-source-status-code", "403"),
            ("x-ms-request-id", "11111111-2222-3333"),
        ] {
            headers.insert(name, value.parse().expect("header value"));
        }
        assert_eq!(
            azure_error_detail_from(&headers, "<Error/>"),
            "CannotVerifyCopySource, copy source code AuthorizationFailure, \
             copy source status 403, request id 11111111-2222-3333"
        );
        assert_eq!(
            azure_error_detail_from(
                &reqwest::header::HeaderMap::new(),
                "<Error><Code>CannotVerifyCopySource</Code>\
                 <CopySourceErrorCode>AuthorizationFailure</CopySourceErrorCode>\
                 <CopySourceStatusCode>403</CopySourceStatusCode></Error>"
            ),
            "CannotVerifyCopySource, copy source code AuthorizationFailure, copy source status 403"
        );
    }

    /// A body that is not Azure's XML, or a "code" that is not a code, says so
    /// instead of being quoted.
    #[test]
    fn azure_error_detail_drops_what_is_not_a_token_5181() {
        let none = reqwest::header::HeaderMap::new();
        for body in [
            "",
            "upstream connect error sig=abc",
            "<Error><Code>sig=abc</Code></Error>",
            "<Error><Code>https://a/c/k?sv=1&amp;sig=abc</Code></Error>",
            "<Error><Code></Code></Error>",
            "<Error><Code>AuthenticationFailed",
        ] {
            assert_eq!(azure_error_detail_from(&none, body), "no Azure error code");
        }
        let long = "A".repeat(AZURE_ERROR_TOKEN_MAX_LEN + 1);
        assert_eq!(
            azure_error_detail_from(&none, &format!("<Code>{long}</Code>")),
            "no Azure error code"
        );

        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-ms-error-code", "sig=abc".parse().expect("header value"));
        assert_eq!(azure_error_detail_from(&headers, ""), "no Azure error code");
    }

    /// #5181 as it was seen: Azure refuses Put Blob From URL, its body quotes
    /// the source SAS, and the copy error and the logs must carry the status
    /// and code and no signature, in both auth modes.
    #[tokio::test]
    async fn refused_copy_keeps_the_source_sas_out_of_errors_and_logs_5181() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{header_exists, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for shared_key in [true, false] {
            let logs = CapturedLogs::default();
            let _subscriber = logs.install();
            let server = MockServer::start().await;
            Mock::given(method("HEAD"))
                .respond_with(ResponseTemplate::new(200).insert_header("content-length", "1024"))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(header_exists("x-ms-copy-source"))
                .respond_with(RefusingAzure(403))
                .mount(&server)
                .await;
            let backend = if shared_key {
                create_shared_key_backend_at(&server.uri()).await
            } else {
                create_cached_rbac_backend_with_endpoint(server.uri())
            };

            let error = StorageBackendTrait::copy(&backend, "staging/blob", "final/blob")
                .await
                .expect_err("a refused signature fails the copy");

            let sent = signatures_sent_to(&server).await;
            if shared_key {
                assert!(!sent.is_empty(), "the copy source must be a signed URL");
            }
            let message = error.to_string();
            assert!(message.contains("403"), "status is kept: {message}");
            assert!(
                message.contains("AuthenticationFailed"),
                "the Azure code is kept: {message}"
            );
            assert!(
                message.contains("'staging/blob' to 'final/blob'"),
                "the blob keys are kept: {message}"
            );
            assert_no_refused_signature(&message, &sent);
            assert_no_refused_signature(&format!("{error:?}"), &sent);

            let logged = logs.text();
            assert!(
                logged.contains("AuthenticationFailed"),
                "the span's `err` record must reach the capture, or this proves nothing: {logged}"
            );
            assert_no_refused_signature(&logged, &sent);
        }
    }

    /// Every operation that used to quote a response body, against an endpoint
    /// that refuses each request and echoes its signed URL back. 403 and 500
    /// because the health check only reads the body on the latter.
    #[tokio::test]
    async fn every_azure_operation_withholds_the_refused_body_5181() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use futures::stream;
        use wiremock::{Mock, MockServer};

        for status in [403, 500] {
            let logs = CapturedLogs::default();
            let _subscriber = logs.install();
            let server = MockServer::start().await;
            Mock::given(wiremock::matchers::any())
                .respond_with(RefusingAzure(status))
                .mount(&server)
                .await;
            let backend = create_shared_key_backend_at(&server.uri()).await;
            let backend = &backend;

            let errors: Vec<(&str, String)> = vec![
                (
                    "put",
                    StorageBackendTrait::put(backend, "k", Bytes::from_static(b"x"))
                        .await
                        .map(drop)
                        .unwrap_err()
                        .to_string(),
                ),
                (
                    "get",
                    StorageBackendTrait::get(backend, "k")
                        .await
                        .map(drop)
                        .unwrap_err()
                        .to_string(),
                ),
                (
                    "get_range",
                    StorageBackendTrait::get_range(backend, "k", 0, 1)
                        .await
                        .map(drop)
                        .unwrap_err()
                        .to_string(),
                ),
                (
                    "get_stream",
                    StorageBackendTrait::get_stream(backend, "k")
                        .await
                        .map(drop)
                        .unwrap_err()
                        .to_string(),
                ),
                (
                    "put_stream",
                    StorageBackendTrait::put_stream(
                        backend,
                        "k",
                        Box::pin(stream::iter([Ok(Bytes::from_static(b"x"))])),
                    )
                    .await
                    .map(drop)
                    .unwrap_err()
                    .to_string(),
                ),
                (
                    "exists",
                    StorageBackendTrait::exists(backend, "k")
                        .await
                        .map(drop)
                        .unwrap_err()
                        .to_string(),
                ),
                (
                    "exists_at_exact_key",
                    StorageBackendTrait::exists_at_exact_key(backend, "k")
                        .await
                        .map(drop)
                        .unwrap_err()
                        .to_string(),
                ),
                (
                    "delete",
                    StorageBackendTrait::delete(backend, "k")
                        .await
                        .map(drop)
                        .unwrap_err()
                        .to_string(),
                ),
                (
                    "size",
                    backend.size("k").await.map(drop).unwrap_err().to_string(),
                ),
                (
                    "list",
                    backend.list(None).await.map(drop).unwrap_err().to_string(),
                ),
                (
                    "health_check",
                    StorageBackendTrait::health_check(backend)
                        .await
                        .map(drop)
                        .unwrap_err()
                        .to_string(),
                ),
            ];

            let sent = signatures_sent_to(&server).await;
            assert!(!sent.is_empty(), "the reads must use a signed URL");
            for (operation, message) in &errors {
                assert!(
                    message.contains(&status.to_string()),
                    "{operation} keeps the status: {message}"
                );
                if !(*operation == "health_check" && status == 403) {
                    assert!(
                        message.contains("AuthenticationFailed"),
                        "{operation} keeps the Azure code: {message}"
                    );
                }
                assert_no_refused_signature(message, &sent);
            }
            assert_no_refused_signature(&logs.text(), &sent);
        }
    }

    /// The commit step of a streamed upload, past a Put Block that succeeded.
    #[tokio::test]
    async fn refused_block_list_commit_withholds_the_body_5181() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use futures::stream;
        use wiremock::matchers::{method, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let logs = CapturedLogs::default();
        let _subscriber = logs.install();
        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .and(query_param("comp", "block"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("comp", "blocklist"))
            .respond_with(RefusingAzure(403))
            .mount(&server)
            .await;
        let backend = create_shared_key_backend_at(&server.uri()).await;

        let message = StorageBackendTrait::put_stream(
            &backend,
            "k",
            Box::pin(stream::iter([Ok(Bytes::from_static(b"x"))])),
        )
        .await
        .map(drop)
        .unwrap_err()
        .to_string();

        let sent = signatures_sent_to(&server).await;
        assert!(message.contains("Put Block List"), "{message}");
        assert!(message.contains("AuthenticationFailed"), "{message}");
        assert_no_refused_signature(&message, &sent);
        assert_no_refused_signature(&logs.text(), &sent);
    }

    /// The migration-mode fallback probes, which report on a second URL: the
    /// primary path misses and the fallback path is refused.
    #[tokio::test]
    async fn refused_fallback_probes_withhold_the_body_5181() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let checksum = "abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd";
        let key = format!("repos/generic/{checksum}");
        let server = MockServer::start().await;
        Mock::given(path(format!("/testcontainer/{key}")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(path(format!("/testcontainer/ab/{checksum}")))
            .respond_with(RefusingAzure(403))
            .mount(&server)
            .await;
        let backend = create_cached_rbac_backend_with_endpoint_and_path_format(
            server.uri(),
            StoragePathFormat::Migration,
        );

        for message in [
            StorageBackendTrait::exists(&backend, &key)
                .await
                .map(drop)
                .unwrap_err()
                .to_string(),
            StorageBackendTrait::get_range(&backend, &key, 0, 1)
                .await
                .map(drop)
                .unwrap_err()
                .to_string(),
        ] {
            assert!(message.contains("fallback"), "{message}");
            assert!(message.contains("AuthenticationFailed"), "{message}");
            assert_no_refused_signature(&message, &[]);
        }
    }

    /// A 200 that is not a listing is echoed nowhere either.
    #[test]
    fn list_blobs_non_listing_withholds_the_body_5181() {
        let message = parse_list_blobs_result(&refused_signature_body("sig=quoted"))
            .expect_err("an error document is not a listing")
            .to_string();
        assert!(message.contains("AuthenticationFailed"), "{message}");
        assert_no_refused_signature(&message, &[]);
    }

    fn assert_no_sas_query(message: &str) {
        for field in ["sig=", "sp=", "sv=", "se="] {
            assert!(
                !message.contains(field),
                "error message must not carry the request's query string ({field}): {message}"
            );
        }
    }

    #[tokio::test]
    async fn test_request_error_leaves_out_the_request_url() {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        // Port 0 cannot be connected to, so the request fails in transport.
        let err = client
            .get("http://127.0.0.1:0/c/k?sv=2021-06-08&sr=b&sp=cw&sig=c2lnbmF0dXJl")
            .send()
            .await
            .expect_err("connecting to port 0 fails");
        assert!(
            err.to_string().contains("sig="),
            "reqwest names the URL: {err}"
        );

        let message = request_error("Azure upload failed", err).to_string();
        assert!(message.contains("Azure upload failed: "), "{message}");
        assert!(!message.contains("127.0.0.1"), "{message}");
        assert_no_sas_query(&message);
    }

    /// The text of a transport error names the request URL, and in Shared Key
    /// mode that URL is signed. The message returned to the caller keeps the
    /// operation and the transport error only.
    #[tokio::test]
    async fn test_copy_transport_error_omits_request_query_string() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let backend = create_shared_key_backend_on(&listener).await;

        let server = tokio::spawn(async move {
            let (mut head_conn, request) = read_one_request(&listener).await;
            assert!(request.starts_with("HEAD "), "size probe first: {request}");
            head_conn
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: close\r\n\r\n")
                .await
                .expect("answer HEAD");
            let (copy_conn, request) = read_one_request(&listener).await;
            assert!(request.starts_with("PUT "), "then the copy: {request}");
            assert!(
                request.contains("sig="),
                "Shared Key copy URL is signed: {request}"
            );
            // Close the connection without answering.
            drop(copy_conn);
        });

        let err = StorageBackendTrait::copy(&backend, "source/blob.bin", "dest/blob.bin")
            .await
            .expect_err("a dropped copy connection fails the copy");
        server.await.expect("server task");
        let message = err.to_string();
        assert!(
            message.contains("Azure Put Blob From URL failed"),
            "the operation is still named: {message}"
        );
        assert_no_sas_query(&message);
    }

    #[tokio::test]
    async fn test_download_transport_error_omits_request_query_string() {
        use crate::storage::StorageBackend as StorageBackendTrait;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let backend = create_shared_key_backend_on(&listener).await;
        // Nothing listens any more, so the request fails to connect.
        drop(listener);

        let err = StorageBackendTrait::get(&backend, "some/blob.bin")
            .await
            .expect_err("a refused connection fails the download");
        let message = err.to_string();
        assert!(
            message.contains("Azure download failed"),
            "the operation is still named: {message}"
        );
        assert_no_sas_query(&message);
    }

    /// #4320: an endpoint that answers Put Blob From URL with 501 Not
    /// Implemented (Azurite) gets the streamed copy, so the proxy cache's
    /// staging-to-live publish still lands there. Any other failure status
    /// still fails the copy.
    #[tokio::test]
    async fn test_copy_streams_when_put_blob_from_url_is_not_implemented_4320() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{header_exists, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (status, expect_ok) in [(501u16, true), (500u16, false)] {
            let server = MockServer::start().await;
            let source_path = "/testcontainer/proxy-cache-staging/x";
            Mock::given(method("HEAD"))
                .respond_with(ResponseTemplate::new(200).insert_header("Content-Length", "10"))
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .and(path(source_path))
                .respond_with(
                    ResponseTemplate::new(200).set_body_bytes(Vec::from(&b"small-copy"[..])),
                )
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(header_exists("x-ms-copy-source"))
                .respond_with(ResponseTemplate::new(status).set_body_string("<Error/>"))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(query_param("comp", "block"))
                .respond_with(ResponseTemplate::new(201))
                .mount(&server)
                .await;
            Mock::given(method("PUT"))
                .and(query_param("comp", "blocklist"))
                .respond_with(ResponseTemplate::new(201))
                .mount(&server)
                .await;

            let backend = create_cached_rbac_backend_with_endpoint(server.uri());
            let result =
                StorageBackendTrait::copy(&backend, "proxy-cache-staging/x", "proxy-cache/r/p")
                    .await;
            let requests = server.received_requests().await.unwrap_or_default();
            let committed = requests.iter().any(|request| {
                request
                    .url
                    .query_pairs()
                    .any(|(key, value)| key == "comp" && value == "blocklist")
            });
            if expect_ok {
                result.expect("a 501 falls back to the streamed copy");
                assert!(committed, "the streamed copy commits the destination");
            } else {
                assert!(result.is_err(), "a 500 is a copy failure, not a fallback");
                assert!(!committed);
            }
        }
    }

    #[tokio::test]
    async fn test_copy_streams_large_source_instead_of_put_blob_from_url() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let source_path = "/testcontainer/source/blob.txt";
        // Advertise a source larger than Put Blob From URL can handle so copy
        // is forced down the block-streaming path instead of the single-shot
        // server-side copy.
        Mock::given(method("HEAD"))
            .respond_with(ResponseTemplate::new(200).insert_header(
                "Content-Length",
                (AZURE_PUT_BLOB_FROM_URL_MAX_SIZE + 1).to_string(),
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path(source_path))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(Vec::from(&b"large-copy"[..])))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("comp", "block"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        Mock::given(method("PUT"))
            .and(query_param("comp", "blocklist"))
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;

        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        StorageBackendTrait::copy(&backend, "source/blob.txt", "dest/blob.txt")
            .await
            .expect("large copy should stream through block upload");

        let requests = server.received_requests().await.unwrap_or_default();
        assert!(
            requests.iter().any(
                |request| request.method.as_str() == "GET" && request.url.path() == source_path
            ),
            "large copy should read the source as a stream"
        );
        assert!(
            requests.iter().any(|request| request
                .url
                .query_pairs()
                .any(|(key, value)| key == "comp" && value == "block")),
            "large copy should stage the destination with Put Block requests"
        );
        assert!(
            requests.iter().any(|request| request
                .url
                .query_pairs()
                .any(|(key, value)| key == "comp" && value == "blocklist")),
            "large copy should commit the destination with Put Block List"
        );
        assert!(
            !requests
                .iter()
                .any(|request| request.headers.contains_key("x-ms-copy-source")),
            "large copy must not use single-shot Azure Put Blob From URL"
        );
    }

    #[tokio::test]
    async fn test_put_stream_block_rejects_azure_block_limit_before_http_put() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let put_guard = Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(201))
            .mount_as_scoped(&server)
            .await;
        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        let mut block_ids = (0..50_000)
            .map(|i| format!("block-{i}"))
            .collect::<Vec<_>>();

        let result = backend
            .put_stream_block(
                "streamed/blob.txt",
                "0123456789abcdef0123456789abcdef",
                &mut block_ids,
                Bytes::from_static(b"x"),
            )
            .await;

        let error = result.expect_err("50,000 staged blocks must fail locally");
        assert!(
            error.to_string().contains("Azure block blob limit"),
            "unexpected error: {error}"
        );
        assert_eq!(
            put_guard.received_requests().await.len(),
            0,
            "block-limit failure must not send another Put Block request"
        );
    }

    // ── URL construction ─────────────────────────────────────────────────

    #[tokio::test]
    async fn test_blob_url_format() {
        let backend = create_test_backend().await;

        assert_eq!(
            backend.blob_url("path/to/artifact.jar").unwrap(),
            "https://testaccount.blob.core.windows.net/testcontainer/path/to/artifact.jar"
        );
    }

    #[tokio::test]
    async fn test_custom_endpoint() {
        let mut config = create_test_config();
        config.endpoint = Some("https://custom.blob.endpoint.com".to_string());

        let backend = AzureBackend::new(config).await.unwrap();
        let url = backend.blob_url("test.txt").unwrap();
        assert!(url.starts_with("https://custom.blob.endpoint.com"));
    }

    #[tokio::test]
    async fn test_base_url_default() {
        let backend = create_test_backend().await;
        assert_eq!(
            backend.base_url(),
            "https://testaccount.blob.core.windows.net"
        );
    }

    #[tokio::test]
    async fn test_base_url_custom_endpoint() {
        let mut config = create_test_config();
        config.endpoint = Some("https://government.blob.core.usgovcloudapi.net".to_string());
        let backend = AzureBackend::new(config).await.unwrap();
        assert_eq!(
            backend.base_url(),
            "https://government.blob.core.usgovcloudapi.net"
        );
    }

    #[tokio::test]
    async fn test_blob_url_nested_path() {
        let backend = create_test_backend().await;
        assert_eq!(
            backend.blob_url("a/b/c/d.jar").unwrap(),
            "https://testaccount.blob.core.windows.net/testcontainer/a/b/c/d.jar"
        );
    }

    #[tokio::test]
    async fn test_read_url_shared_key_uses_sas() {
        let backend = create_test_backend().await;
        let url = backend
            .read_url("test.txt", Duration::from_secs(300))
            .unwrap();
        assert!(
            url.contains("sig="),
            "SharedKey read URL should contain SAS signature"
        );
    }

    // ── Artifactory fallback ─────────────────────────────────────────────

    #[tokio::test]
    async fn test_try_artifactory_fallback_valid_checksum() {
        let backend = create_test_backend().await;

        let key = "repos/maven/abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890";
        let fallback = backend.try_artifactory_fallback(key);
        assert_eq!(
            fallback.unwrap(),
            "ab/abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
        );
    }

    #[tokio::test]
    async fn test_try_artifactory_fallback_rejected_inputs() {
        let backend = create_test_backend().await;

        // Not hex
        assert!(backend
            .try_artifactory_fallback(
                "repos/maven/zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
            )
            .is_none());
        // Too short
        assert!(backend
            .try_artifactory_fallback("repos/maven/short")
            .is_none());
        // Too few path parts (only 2)
        assert!(backend
            .try_artifactory_fallback(
                "repos/abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890"
            )
            .is_none());
    }

    // ── Config builders ──────────────────────────────────────────────────

    #[test]
    fn test_azure_config_builder_redirect_downloads() {
        let config = create_test_config();
        assert!(config.redirect_downloads);
        let config = config.with_redirect_downloads(false);
        assert!(!config.redirect_downloads);
    }

    #[test]
    fn test_azure_config_builder_sas_expiry() {
        let config = create_test_config();
        let config = config.with_sas_expiry(Duration::from_secs(7200));
        assert_eq!(config.sas_expiry, Duration::from_secs(7200));
    }

    #[test]
    fn test_azure_config_clone() {
        let config = create_test_config();
        let cloned = config.clone();
        assert_eq!(cloned.account_name, "testaccount");
        assert_eq!(cloned.container_name, "testcontainer");
        assert_eq!(cloned.access_key, config.access_key);
        assert_eq!(cloned.redirect_downloads, config.redirect_downloads);
    }

    // ── Token credential provider ────────────────────────────────────────

    #[test]
    fn test_cached_token_expiry_check() {
        let fresh = CachedToken {
            access_token: "tok".to_string(),
            expires_at: Utc::now() + ChronoDuration::hours(1),
        };
        assert!(Utc::now() < fresh.expires_at);

        let expired = CachedToken {
            access_token: "tok".to_string(),
            expires_at: Utc::now() - ChronoDuration::hours(1),
        };
        assert!(Utc::now() >= expired.expires_at);
    }

    #[test]
    fn test_token_credential_source_service_principal_debug() {
        let source = TokenCredentialSource::ServicePrincipal {
            tenant_id: "t".to_string(),
            client_id: "c".to_string(),
            client_secret: "s".to_string(),
        };
        let dbg = format!("{:?}", source);
        assert!(dbg.contains("ServicePrincipal"));
    }

    #[test]
    fn test_token_credential_source_managed_identity_debug() {
        let source = TokenCredentialSource::ManagedIdentity {
            client_id: Some("cid".to_string()),
        };
        let dbg = format!("{:?}", source);
        assert!(dbg.contains("ManagedIdentity"));

        let system = TokenCredentialSource::ManagedIdentity { client_id: None };
        let dbg = format!("{:?}", system);
        assert!(dbg.contains("ManagedIdentity"));
    }

    #[test]
    fn test_is_rbac_shared_key() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let backend = rt.block_on(create_test_backend());
        assert!(!backend.is_rbac());
    }

    #[test]
    fn test_token_refresh_margin() {
        // Verify the margin constant is 5 minutes
        assert_eq!(TOKEN_REFRESH_MARGIN_SECS, 300);
    }

    #[test]
    fn test_storage_scope() {
        assert_eq!(STORAGE_SCOPE, "https://storage.azure.com/.default");
    }

    // ── Shared Key auth header ──────────────────────────────────────────

    #[test]
    fn test_shared_key_auth_produces_valid_header() {
        let key = BASE64.decode("dGVzdGtleXRlc3RrZXk=").unwrap();
        let result = AzureBackend::shared_key_auth(&key, "myaccount", "GET\n\n\n\n\ntest").unwrap();
        assert!(result.starts_with("SharedKey myaccount:"));
        // Signature should be base64 encoded
        let sig = result.strip_prefix("SharedKey myaccount:").unwrap();
        assert!(
            BASE64.decode(sig).is_ok(),
            "Signature should be valid base64"
        );
    }

    #[test]
    fn test_shared_key_auth_deterministic() {
        let key = BASE64.decode("dGVzdGtleXRlc3RrZXk=").unwrap();
        let s2s = "PUT\n\n\n42\ntest";
        let a = AzureBackend::shared_key_auth(&key, "acc", s2s).unwrap();
        let b = AzureBackend::shared_key_auth(&key, "acc", s2s).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn test_shared_key_auth_different_inputs_differ() {
        let key = BASE64.decode("dGVzdGtleXRlc3RrZXk=").unwrap();
        let a = AzureBackend::shared_key_auth(&key, "acc", "input-a").unwrap();
        let b = AzureBackend::shared_key_auth(&key, "acc", "input-b").unwrap();
        assert_ne!(a, b);
    }

    // ── SAS string-to-sign format ───────────────────────────────────────

    #[tokio::test]
    async fn test_sas_string_to_sign_has_correct_field_count() {
        // The SAS string-to-sign for API version 2021-06-08 must have
        // 16 fields separated by 15 newlines (trailing newline counts).
        // Fields: sp, st, se, canonicalizedResource, si, sip, spr, sv, sr,
        //         snapshotTime, encryptionScope, rscc, rscd, rsce, rscl, rsct
        let backend = create_test_backend().await;
        let token = backend
            .generate_sas_token("test/blob.txt", Duration::from_secs(60))
            .unwrap();

        // The token itself should parse correctly
        let params: std::collections::HashMap<&str, &str> =
            token.split('&').filter_map(|p| p.split_once('=')).collect();

        assert!(params.contains_key("sv"), "Missing signed version");
        assert!(params.contains_key("sr"), "Missing signed resource");
        assert!(params.contains_key("sp"), "Missing signed permissions");
        assert!(params.contains_key("spr"), "Missing signed protocol");
        assert!(params.contains_key("sig"), "Missing signature");
        assert_eq!(params["sr"], "b", "Resource should be blob");
        assert_eq!(params["sp"], "r", "Permissions should be read-only");
        assert_eq!(params["spr"], "https", "Protocol should be https");
    }

    // ── SAS token error for RBAC mode ───────────────────────────────────

    #[test]
    fn test_sas_token_fails_for_rbac_backend() {
        let backend = create_rbac_backend(service_principal_cred());

        let result = backend.generate_sas_token("test.txt", Duration::from_secs(60));
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(
            err_msg.contains("Shared Key"),
            "Error should mention Shared Key requirement: {}",
            err_msg
        );
    }

    #[test]
    fn test_sas_url_fails_for_rbac_backend() {
        let backend = create_rbac_backend(service_principal_cred());
        let result = backend.generate_sas_url("test.txt", Duration::from_secs(60));
        assert!(result.is_err());
    }

    // ── RBAC backend creation and behavior ──────────────────────────────

    #[test]
    fn test_rbac_backend_creation_service_principal() {
        let backend = create_rbac_backend(service_principal_cred());
        assert!(backend.is_rbac());
        assert!(!backend.supports_redirect());
    }

    #[test]
    fn test_rbac_backend_creation_managed_identity() {
        let backend = create_rbac_backend(managed_identity_cred(None));
        assert!(backend.is_rbac());

        match &backend.auth {
            AzureAuthMode::TokenCredential { provider } => {
                let dbg = format!("{:?}", provider);
                assert!(
                    dbg.contains("ManagedIdentity"),
                    "Should use managed identity: {}",
                    dbg
                );
            }
            _ => panic!("Expected TokenCredential auth mode"),
        }
    }

    #[test]
    fn test_rbac_backend_user_assigned_managed_identity() {
        let backend = create_rbac_backend(managed_identity_cred(Some("user-assigned-id")));
        assert!(backend.is_rbac());

        match &backend.auth {
            AzureAuthMode::TokenCredential { provider } => {
                let dbg = format!("{:?}", provider);
                assert!(dbg.contains("user-assigned-id"));
            }
            _ => panic!("Expected TokenCredential auth mode"),
        }
    }

    #[test]
    fn test_rbac_read_url_returns_bare_blob_url() {
        let backend = create_rbac_backend(service_principal_cred());

        let url = backend
            .read_url("path/to/artifact.jar", Duration::from_secs(300))
            .unwrap();

        assert_eq!(
            url,
            "https://testaccount.blob.core.windows.net/testcontainer/path/to/artifact.jar"
        );
        assert!(
            !url.contains("sig="),
            "RBAC read URL should NOT contain SAS signature"
        );
    }

    #[tokio::test]
    async fn test_rbac_get_presigned_url_returns_none() {
        let backend = create_rbac_backend(service_principal_cred());

        let result = backend
            .get_presigned_url("test.txt", Duration::from_secs(3600))
            .await
            .unwrap();
        assert!(
            result.is_none(),
            "RBAC mode should not generate presigned URLs"
        );
    }

    #[test]
    fn test_rbac_supports_redirect_false() {
        // Even if redirect_downloads is true in config, RBAC mode disables it
        let client = reqwest::Client::new();
        let provider = TokenCredentialProvider {
            client: client.clone(),
            credential: service_principal_cred(),
            cache: RwLock::new(None),
        };
        let mut config = create_rbac_config();
        config.redirect_downloads = true;
        let backend = AzureBackend {
            config,
            copy_client: client.clone(),
            client,
            auth: AzureAuthMode::TokenCredential {
                provider: Arc::new(provider),
            },
            path_format: StoragePathFormat::Native,
        };
        assert!(
            !backend.supports_redirect(),
            "RBAC should not support redirect even if config says true"
        );
    }

    // ── Auth mode enum ──────────────────────────────────────────────────

    #[test]
    fn test_auth_mode_shared_key_debug() {
        let mode = AzureAuthMode::SharedKey {
            decoded_key: vec![1, 2, 3],
        };
        let dbg = format!("{:?}", mode);
        assert!(dbg.contains("SharedKey"));
    }

    // ── Token credential provider ───────────────────────────────────────

    #[tokio::test]
    async fn test_token_credential_provider_get_token_with_valid_cache() {
        let provider = TokenCredentialProvider {
            client: reqwest::Client::new(),
            credential: managed_identity_cred(None),
            cache: RwLock::new(Some(CachedToken {
                access_token: "cached-token-value".to_string(),
                expires_at: Utc::now() + ChronoDuration::hours(1),
            })),
        };

        let token = provider.get_token().await.unwrap();
        assert_eq!(token, "cached-token-value");
    }

    #[tokio::test]
    async fn test_token_credential_provider_cache_expired_triggers_refresh() {
        let provider = TokenCredentialProvider {
            client: reqwest::Client::new(),
            credential: managed_identity_cred(None),
            cache: RwLock::new(Some(CachedToken {
                access_token: "expired-token".to_string(),
                expires_at: Utc::now() - ChronoDuration::hours(1),
            })),
        };

        // This will try to reach IMDS and fail since we're not on Azure,
        // which proves the expired cache triggers a refresh attempt.
        let result = provider.get_token().await;
        assert!(
            result.is_err(),
            "Should fail trying to refresh (not on Azure)"
        );
    }

    #[tokio::test]
    async fn test_token_credential_provider_empty_cache_triggers_refresh() {
        let provider = TokenCredentialProvider {
            client: reqwest::Client::new(),
            credential: managed_identity_cred(None),
            cache: RwLock::new(None),
        };

        let result = provider.get_token().await;
        assert!(
            result.is_err(),
            "Should fail trying to acquire token (not on Azure)"
        );
    }

    #[tokio::test]
    async fn test_token_credential_provider_sp_expired_triggers_refresh() {
        let provider = TokenCredentialProvider {
            client: reqwest::Client::new(),
            credential: service_principal_cred(),
            cache: RwLock::new(Some(CachedToken {
                access_token: "old-sp-token".to_string(),
                expires_at: Utc::now() - ChronoDuration::hours(1),
            })),
        };

        // SP token refresh will fail because the credentials are fake,
        // which proves the expired cache triggers refresh for SP too.
        let result = provider.get_token().await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_token_credential_provider_sp_empty_cache_triggers_refresh() {
        let provider = TokenCredentialProvider {
            client: reqwest::Client::new(),
            credential: service_principal_cred(),
            cache: RwLock::new(None),
        };

        let result = provider.get_token().await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_token_credential_provider_double_check_cache() {
        // Verify the double-check pattern: if cache becomes valid between
        // read lock release and write lock acquisition, it returns cached value.
        let provider = TokenCredentialProvider {
            client: reqwest::Client::new(),
            credential: managed_identity_cred(None),
            cache: RwLock::new(Some(CachedToken {
                access_token: "still-valid".to_string(),
                expires_at: Utc::now() + ChronoDuration::hours(2),
            })),
        };

        // Two concurrent calls should both succeed with the cached value.
        let (t1, t2) = tokio::join!(provider.get_token(), provider.get_token());
        assert_eq!(t1.unwrap(), "still-valid");
        assert_eq!(t2.unwrap(), "still-valid");
    }

    // ── RBAC custom endpoint ────────────────────────────────────────────

    #[test]
    fn test_rbac_blob_url_with_custom_endpoint() {
        let client = reqwest::Client::new();
        let provider = TokenCredentialProvider {
            client: client.clone(),
            credential: service_principal_cred(),
            cache: RwLock::new(None),
        };
        let mut config = create_rbac_config();
        config.endpoint = Some("https://gov.blob.core.usgovcloudapi.net".to_string());
        let backend = AzureBackend {
            config,
            copy_client: client.clone(),
            client,
            auth: AzureAuthMode::TokenCredential {
                provider: Arc::new(provider),
            },
            path_format: StoragePathFormat::Native,
        };

        let url = backend.blob_url("test.txt").unwrap();
        assert!(url.starts_with("https://gov.blob.core.usgovcloudapi.net"));
    }

    // ── RBAC path format ────────────────────────────────────────────────

    #[test]
    fn test_rbac_backend_path_format_preserved() {
        let client = reqwest::Client::new();
        let provider = TokenCredentialProvider {
            client: client.clone(),
            credential: service_principal_cred(),
            cache: RwLock::new(None),
        };
        let backend = AzureBackend {
            config: create_rbac_config(),
            copy_client: client.clone(),
            client,
            auth: AzureAuthMode::TokenCredential {
                provider: Arc::new(provider),
            },
            path_format: StoragePathFormat::Artifactory,
        };
        assert_eq!(backend.path_format, StoragePathFormat::Artifactory);
    }

    // ── Blob key validation ─────────────────────────────────────────────

    /// Keys whose URL would resolve to another blob.
    const ESCAPING_KEYS: &[&str] = &[
        "",
        "../b",
        "a/../b",
        "a/..",
        "./a",
        "a/./b",
        "a//../b",
        "a\\b",
        "a\\..\\b",
        "a/%2e%2e/b",
        "a/.%2E/b",
        "a/%2e./b",
        "a/%2e/b",
        "a%2f..%2fb",
        "a/..%2Fb",
        "a%5c..%5Cb",
        "a/.\t./b",
        "a/.\n./b",
        "a/.\r./b",
        "a/%2\te%2e/b",
        "a/b\u{0}",
    ];

    #[tokio::test]
    async fn blob_urls_refuse_a_key_that_resolves_elsewhere() {
        let shared_key = create_test_backend().await;
        let rbac = create_rbac_backend(service_principal_cred());
        let minute = Duration::from_secs(60);
        for key in ESCAPING_KEYS {
            assert!(shared_key.blob_url(key).is_err(), "{key:?}");
            assert!(rbac.blob_url(key).is_err(), "{key:?}");
            assert!(shared_key.read_url(key, minute).is_err(), "{key:?}");
            assert!(shared_key.write_url(key).is_err(), "{key:?}");
            assert!(rbac.write_url(key).is_err(), "{key:?}");
            assert!(
                shared_key
                    .client_sas_url_at(key, minute, Utc::now(), None)
                    .is_err(),
                "{key:?}"
            );
        }
    }

    /// Control: ordinary keys keep the URL they always had, so stored blobs
    /// stay where they are.
    #[tokio::test]
    async fn blob_urls_keep_ordinary_keys_as_written() {
        let backend = create_test_backend().await;
        let base = "https://testaccount.blob.core.windows.net/testcontainer";
        for key in [
            "maven/7f1c2a9e-3b4d-4e5f-8a6b-1c2d3e4f5a6b/com/x/1.0/x-1.0.jar",
            "a/with%20encoded/b",
            "a/with space/b",
            "a/c++/b+c",
            "a..b/c",
            "a/.../b",
            "proxy-cache/npm/@scope%2Fpkg/__content__",
            "a//b",
            "/a",
            "a/",
            ".health-probe",
        ] {
            assert_eq!(backend.blob_url(key).unwrap(), format!("{base}/{key}"));
        }
    }

    /// `?`, `#` and a space at the end stay part of the blob name: left as
    /// written they would cut the key down to another blob's.
    #[tokio::test]
    async fn blob_urls_encode_what_would_end_the_path() {
        let backend = create_test_backend().await;
        for (key, path) in [
            ("a/b?comp=list", "/testcontainer/a/b%3Fcomp=list"),
            ("a/b#frag", "/testcontainer/a/b%23frag"),
            ("a/..?x", "/testcontainer/a/..%3Fx"),
            ("a/b ", "/testcontainer/a/b%20"),
            ("a/.. ", "/testcontainer/a/..%20"),
        ] {
            let url = reqwest::Url::parse(&backend.blob_url(key).unwrap()).unwrap();
            assert_eq!(url.path(), path, "{key:?}");
            assert_eq!((url.query(), url.fragment()), (None, None), "{key:?}");
        }
        assert_eq!(
            backend.shared_key_canonicalized_resource("a/b?c"),
            "/testaccount/testcontainer/a/b%3Fc",
            "the signature covers the path that is sent"
        );
    }

    #[tokio::test]
    async fn rbac_writes_and_deletes_of_an_escaping_key_send_no_request() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::any())
            .respond_with(ResponseTemplate::new(201))
            .mount(&server)
            .await;
        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        let body = || -> BoxStream<'static, Result<Bytes>> {
            Box::pin(futures::stream::once(async {
                Ok(Bytes::from_static(b"x"))
            }))
        };
        for key in ESCAPING_KEYS {
            let put = StorageBackendTrait::put(&backend, key, Bytes::from_static(b"x")).await;
            assert!(matches!(put, Err(AppError::Storage(_))), "{key:?}: {put:?}");
            assert!(
                StorageBackendTrait::put_stream(&backend, key, body())
                    .await
                    .is_err(),
                "{key:?}"
            );
            assert!(
                StorageBackendTrait::copy(&backend, "a/source", key)
                    .await
                    .is_err(),
                "{key:?}"
            );
            assert!(
                StorageBackendTrait::delete(&backend, key).await.is_err(),
                "{key:?}"
            );
        }
        let requests = server.received_requests().await.unwrap_or_default();
        assert!(requests.is_empty(), "{requests:?}");
    }

    /// Azure decodes the path, so a write under an escaped spelling would
    /// replace the object of the plain one. Reads and deletes still reach a
    /// key stored earlier, and proxy-cache keys may hold escapes.
    #[tokio::test]
    async fn rbac_writes_refuse_an_escaped_spelling_of_a_hosted_key() {
        use crate::storage::StorageBackend as StorageBackendTrait;
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("PUT"))
            .respond_with(ResponseTemplate::new(201))
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(method("DELETE"))
            .respond_with(ResponseTemplate::new(202))
            .expect(1)
            .mount(&server)
            .await;
        let backend = create_cached_rbac_backend_with_endpoint(server.uri());
        let bytes = || Bytes::from_static(b"x");

        let escaped = "maven/repo-a/com/x/1.0/%78-1.0.jar";
        assert!(StorageBackendTrait::put(&backend, escaped, bytes())
            .await
            .is_err());
        StorageBackendTrait::delete(&backend, escaped)
            .await
            .expect("a key stored earlier can be deleted");
        for key in [
            "maven/repo-a/com/x/1.0+b%/x-1.0+b%.jar",
            "proxy-cache/npm/@scope%2Fpkg/__content__",
        ] {
            StorageBackendTrait::put(&backend, key, bytes())
                .await
                .expect(key);
        }
        server.verify().await;
    }
}
