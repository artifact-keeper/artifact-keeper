//! Shared HTTP client builder with custom CA certificate support.
//!
//! All code that creates a `reqwest::Client` should call [`default_client`] for
//! a ready-to-use client, or [`base_client_builder`] when extra configuration
//! (timeouts, user-agent, etc.) is needed before building. This ensures that
//! custom CA certificates (configured via `CUSTOM_CA_CERT_PATH`) are loaded
//! consistently across the application.

use reqwest::redirect::Policy;
use reqwest::tls::Certificate;
use reqwest::ClientBuilder;
use std::time::Duration;

use crate::services::env_proxy_guard::EnvProxyGuard;

/// Maximum number of redirects we will follow even if every hop passes
/// the SSRF check. Matches reqwest's historical default and prevents
/// loops or pathological chains from tying up workers.
const MAX_REDIRECTS: usize = 10;

/// The `User-Agent` every outbound client sends unless a request overrides it
/// (#5110). Web application firewalls often refuse requests without one, and
/// it makes this backend's traffic identifiable in upstream logs.
pub const DEFAULT_USER_AGENT: &str = concat!("artifact-keeper/", env!("CARGO_PKG_VERSION"));

/// A bare [`ClientBuilder`] that already sends [`DEFAULT_USER_AGENT`].
///
/// The builders in this module start from it. Code that must not use the SSRF
/// resolver (cloud metadata endpoints, presigned storage URLs, the AWS control
/// plane) starts from it too, instead of `reqwest::Client::builder()`, so no
/// outbound client goes without a User-Agent. A per-request `User-Agent`
/// header, such as a repository's custom one, still takes precedence.
pub fn plain_client_builder() -> ClientBuilder {
    reqwest::Client::builder().user_agent(DEFAULT_USER_AGENT)
}

/// Log detected proxy environment variables once at startup so operators can
/// confirm that `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` are (or are not)
/// reaching the backend process.
fn log_proxy_env() {
    use std::sync::Once;
    static LOG_ONCE: Once = Once::new();
    LOG_ONCE.call_once(|| {
        let https = std::env::var("HTTPS_PROXY")
            .or_else(|_| std::env::var("https_proxy"))
            .ok();
        let http = std::env::var("HTTP_PROXY")
            .or_else(|_| std::env::var("http_proxy"))
            .ok();
        let all = std::env::var("ALL_PROXY")
            .or_else(|_| std::env::var("all_proxy"))
            .ok();
        let no = std::env::var("NO_PROXY")
            .or_else(|_| std::env::var("no_proxy"))
            .ok();
        let resolves = crate::services::env_proxy_guard::env_proxy_resolves_destinations();
        if crate::services::env_proxy_guard::env_proxy_configured() {
            // A proxy env value may embed `user:pass@` userinfo, which this
            // line previously printed verbatim at INFO. Redact it — the same
            // rule the per-repository egress proxy applies to its stored URL
            // (#2469). Host and port survive, which is all an operator needs
            // to confirm the value reached the process.
            let redact = |v: &Option<String>| {
                v.as_deref()
                    .map(crate::services::egress_proxy::redact_proxy_url)
            };
            tracing::info!(
                https_proxy = ?redact(&https),
                http_proxy = ?redact(&http),
                all_proxy = ?redact(&all),
                no_proxy = ?no,
                "HTTP proxy configuration detected"
            );
            warn_on_env_proxy_posture(
                crate::services::env_proxy_guard::upstream_env_proxy_mode(),
                crate::api::validation::upstream_allow_private_ips_enabled(),
                resolves,
            );
            warn_on_delegated_resolution(resolves, true);
        } else {
            tracing::debug!("No HTTP proxy environment variables set");
            warn_on_delegated_resolution(resolves, false);
        }
    });
}

/// Startup note for `AK_ENV_PROXY_RESOLVES_DESTINATIONS` (#6747, #7226).
/// Returns the message for tests.
fn warn_on_delegated_resolution(enabled: bool, proxy_configured: bool) -> Option<&'static str> {
    if !enabled {
        return None;
    }
    if !proxy_configured {
        const MSG: &str = "AK_ENV_PROXY_RESOLVES_DESTINATIONS=true has no effect: no HTTP_PROXY, \
             HTTPS_PROXY or ALL_PROXY is set";
        tracing::warn!("{MSG}");
        return Some(MSG);
    }
    const MSG: &str = "AK_ENV_PROXY_RESOLVES_DESTINATIONS=true: a proxied host name that does not \
         resolve here goes to the environment proxy without an address check. The proxy's \
         destination policy must refuse loopback, link-local, metadata and internal ranges";
    tracing::warn!(target: "security", "{MSG}");
    Some(MSG)
}

/// Startup note on how the guarded clients use a detected environment proxy
/// (#5459). Returns the message for tests.
fn warn_on_env_proxy_posture(
    mode: crate::services::env_proxy_guard::UpstreamEnvProxyMode,
    upstream_allow_private_ips: bool,
    resolves_destinations: bool,
) -> Option<&'static str> {
    use crate::services::env_proxy_guard::UpstreamEnvProxyMode;
    match mode {
        UpstreamEnvProxyMode::Ignore => {
            tracing::info!(
                "AK_UPSTREAM_ENV_PROXY=ignore: Remote and other upstream fetches connect \
                 directly; webhook, SSO and internal-service requests still use the proxy"
            );
            None
        }
        UpstreamEnvProxyMode::Check if !upstream_allow_private_ips && resolves_destinations => {
            const MSG: &str = "Outbound requests go through the environment proxy. Each \
                 destination that resolves here is checked here first, but the proxy resolves \
                 it again on its own: give the proxy a destination policy that refuses \
                 loopback, link-local, metadata and internal ranges, or set \
                 AK_UPSTREAM_ENV_PROXY=ignore to keep upstream fetches off the proxy";
            tracing::warn!(target: "security", "{MSG}");
            Some(MSG)
        }
        UpstreamEnvProxyMode::Check if !upstream_allow_private_ips => {
            const MSG: &str = "Outbound requests go through the environment proxy. Each \
                 destination is resolved and checked here first, but the proxy resolves it \
                 again on its own: give the proxy a destination policy that refuses loopback, \
                 link-local, metadata and internal ranges, or set AK_UPSTREAM_ENV_PROXY=ignore \
                 to keep upstream fetches off the proxy";
            tracing::warn!(target: "security", "{MSG}");
            Some(MSG)
        }
        UpstreamEnvProxyMode::Check => None,
    }
}

/// Return a [`ClientBuilder`] pre-loaded with custom CA certificates when
/// the `CUSTOM_CA_CERT_PATH` environment variable is set.
///
/// The variable should point to a PEM file containing one or more CA
/// certificates. This is required for HTTPS connections to internal services
/// (Artifactory, Nexus, remote repositories) that use certificates signed by
/// a private CA.
///
/// Under an environment proxy the destination of every proxied request is
/// checked first, or the proxy is not used at all with
/// `AK_UPSTREAM_ENV_PROXY=ignore` (#5459, see
/// [`crate::services::env_proxy_guard`]). A caller's later `.no_proxy()`
/// removes the routing but keeps the destination-check connector layer, so
/// the fail-closed checks continue for any destination the environment
/// proxy would have carried; a caller with its own routing should start from
/// [`base_client_builder_without_env_proxy`] instead.
pub fn base_client_builder() -> ClientBuilder {
    upstream_client_builder(upstream_env_guard())
}

/// [`base_client_builder`] for a client that sends a credential in a header
/// `reqwest` does not know to be one (`X-JFrog-Art-Api`, `X-Api-Key`), or in
/// the body, which a 307 or 308 repeats.
///
/// `reqwest` drops `Authorization` and cookies when a redirect leaves the
/// origin, but it repeats every other header. This client therefore follows a
/// redirect only on the same origin (see [`leaves_origin`]). Any other hop is
/// not followed: the caller gets the 3xx response and can request the new
/// location itself, without the credential
/// ([`redirect_to_another_origin`]).
pub fn credentialed_client_builder() -> ClientBuilder {
    let guard = upstream_env_guard();
    upstream_client_builder(guard.clone())
        .redirect(upstream_redirect_policy(guard, RedirectScope::SameOrigin))
}

/// The environment proxy of the upstream clients, or `None` with
/// `AK_UPSTREAM_ENV_PROXY=ignore`.
fn upstream_env_guard() -> Option<EnvProxyGuard> {
    use crate::services::env_proxy_guard::{upstream_env_proxy_mode, UpstreamEnvProxyMode};
    match upstream_env_proxy_mode() {
        UpstreamEnvProxyMode::Check => Some(EnvProxyGuard::from_env(
            crate::api::validation::OutboundUrlContext::Upstream,
        )),
        UpstreamEnvProxyMode::Ignore => None,
    }
}

/// [`base_client_builder`] that never uses the environment proxy, for a
/// caller that sets its own routing (a per-repository `direct` or
/// `explicit` egress proxy).
pub fn base_client_builder_without_env_proxy() -> ClientBuilder {
    upstream_client_builder(None)
}

/// [`base_client_builder`] with the environment proxy behind `guard`, or
/// none at all.
pub(crate) fn upstream_client_builder(guard: Option<EnvProxyGuard>) -> ClientBuilder {
    log_proxy_env();

    let builder = plain_client_builder().redirect(ssrf_redirect_policy(guard.clone()));
    let builder = match guard {
        Some(guard) => with_guarded_env_proxy(
            builder,
            &guard,
            crate::services::ssrf_dns::ssrf_guard_resolver,
        ),
        // No proxy is dialed, so nothing may be exempted from the guard.
        None => builder.no_proxy().dns_resolver(
            crate::services::ssrf_dns::ssrf_guard_resolver_exempting(Default::default()),
        ),
    };
    let builder = builder
        // This crate's own `Cargo.toml` requests only `["json", "stream",
        // "form"]`, but Cargo unifies features for a single resolved
        // `reqwest` version across the whole build: the `opensearch` crate
        // (full-text search) pulls in `reqwest` with its `gzip` feature
        // enabled, which silently switches EVERY `reqwest::Client` in this
        // binary — including this one — into auto content-negotiation mode.
        // That makes the client add `Accept-Encoding: gzip` to outbound
        // upstream requests and, on any response upstream compresses,
        // transparently decode the body AND strip both `Content-Encoding`
        // and `Content-Length` from `response.headers()` before this proxy's
        // header-capture code ever sees them. A CDN that compresses
        // responses above a size threshold (observed live against
        // huggingface.co's CloudFront) then reaches the client with no
        // Content-Length, which `huggingface_hub`'s HEAD-based metadata
        // check hard-requires (`FileMetadataError: Distant resource does not
        // have a Content-Length`) — small responses stay under the
        // threshold and are unaffected, which is why this only shows up on
        // larger upstream files. `no_gzip`/`no_brotli`/`no_deflate`/
        // `no_zstd` are documented by reqwest to exist for exactly this
        // "another dependency enabled it" scenario: they stop the
        // auto-negotiation (no automatic `Accept-Encoding`, no automatic
        // decode) regardless of which decompression features happen to be
        // compiled in, so every proxied format's Content-Length survives
        // intact.
        //
        // Only `gzip` is actually in the resolved feature set today; the other
        // three are defensive, so a future dependency enabling brotli/zstd
        // cannot silently re-introduce the same bug.
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .no_zstd()
        // Disabling the codecs makes reqwest/tower-http send *no*
        // `Accept-Encoding` at all, and RFC 9110 §12.5.3 reads an absent
        // header as "any content coding is acceptable" — the opposite of what
        // this client can handle now that nothing decodes. Advertise identity
        // explicitly so a compliant upstream does not elect a coding we would
        // then pass through to the client. This is belt-and-braces with the
        // `content_encoding` plumbing in `proxy_service`: object stores
        // (notably S3) return a stored `Content-Encoding` regardless of what
        // the request advertised, so the header must still be forwarded
        // faithfully when it does appear.
        //
        // Composes with tower-http's decompression layer, which only inserts
        // `Accept-Encoding` when the entry is vacant — this explicit value
        // wins.
        .default_headers({
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(
                reqwest::header::ACCEPT_ENCODING,
                reqwest::header::HeaderValue::from_static("identity"),
            );
            headers
        });

    apply_custom_ca_cert(builder)
}

/// Return a [`ClientBuilder`] for **operator-configured, trusted
/// internal-service** endpoints (the scanner-adapter `TRIVY_ADAPTER_URL`,
/// Dependency-Track, OpenSCAP). It mirrors [`base_client_builder`] — same
/// custom-CA handling — but wires the SSRF DNS resolver and redirect policy
/// in the trusted-internal trust class, so a scanner-adapter on a private
/// network (the normal in-cluster topology) is reachable WITHOUT any
/// `AK_SSRF_ALLOW_PRIVATE_CIDRS` operator knob. Cloud-metadata, loopback and
/// link-local addresses stay hard-blocked at connect time and across
/// redirects (issue #2389).
///
/// This must ONLY be used for URLs that come from server configuration, never
/// for attacker/user-influenceable targets (remote-repo upstreams, proxy
/// URLs, webhooks, plugins) — those keep using [`base_client_builder`], which
/// stays fail-closed.
pub fn internal_service_client_builder() -> ClientBuilder {
    scoped_internal_service_client_builder(RedirectScope::AnyOrigin)
}

/// [`internal_service_client_builder`] for a client that sends a credential in
/// a header `reqwest` does not know to be one (`X-Api-Key`). It follows a
/// redirect only on the same origin, see [`credentialed_client_builder`].
pub fn credentialed_internal_service_client_builder() -> ClientBuilder {
    scoped_internal_service_client_builder(RedirectScope::SameOrigin)
}

fn scoped_internal_service_client_builder(scope: RedirectScope) -> ClientBuilder {
    log_proxy_env();

    let guard =
        EnvProxyGuard::from_env(crate::api::validation::OutboundUrlContext::TrustedInternal);
    let builder =
        plain_client_builder().redirect(ssrf_internal_redirect_policy(Some(guard.clone()), scope));
    let builder = with_guarded_env_proxy(
        builder,
        &guard,
        crate::services::ssrf_dns::ssrf_guard_resolver_internal,
    );

    apply_custom_ca_cert(builder)
}

/// Return a [`ClientBuilder`] for **webhook delivery** requests. Mirrors
/// [`base_client_builder`] — same custom-CA handling — but wires the SSRF
/// DNS resolver and redirect policy in the webhook trust class, so the
/// connect-time IP check honors the same `WEBHOOK_ALLOW_PRIVATE_IPS` /
/// `AK_SSRF_ALLOW_PRIVATE_CIDRS` opt-ins as the validation-time check
/// instead of unconditionally re-blocking private targets under the
/// upstream context (issue #2380). With no toggle set, behavior is
/// identical to [`base_client_builder`] (fail-closed), and cloud-metadata,
/// loopback and link-local addresses stay hard-blocked at connect time and
/// across redirects regardless of any toggle.
///
/// A redirect to another origin is not followed: the delivery ends with the
/// 3xx status. The request carries the webhook's custom headers, which are
/// credentials for the configured receiver, and on a 307 or 308 the payload.
pub fn webhook_client_builder() -> ClientBuilder {
    log_proxy_env();

    let guard = EnvProxyGuard::from_env(crate::api::validation::OutboundUrlContext::Webhook);
    let builder =
        plain_client_builder().redirect(ssrf_webhook_redirect_policy(Some(guard.clone())));
    let builder = without_idle_plain_http_proxy_connections(
        with_guarded_env_proxy(
            builder,
            &guard,
            crate::services::ssrf_dns::ssrf_guard_resolver_webhook,
        ),
        &guard,
    );

    apply_custom_ca_cert(builder)
}

/// Build and return a ready-to-use webhook-delivery client (see
/// [`webhook_client_builder`]).
///
/// Panics if the client cannot be built (should not happen in practice).
pub fn webhook_client() -> reqwest::Client {
    webhook_client_builder()
        .build()
        .expect("failed to build webhook HTTP client")
}

/// Return a [`ClientBuilder`] for **SSO/OIDC identity-provider fetches**
/// (discovery, token, JWKS, userinfo against a configured IdP). Mirrors
/// [`base_client_builder`] — same custom-CA handling — but wires the SSRF
/// DNS resolver and redirect policy in the SSO trust class, so the
/// connect-time IP check honors `SSO_ALLOW_PRIVATE_IPS` /
/// `AK_SSRF_ALLOW_PRIVATE_CIDRS` instead of unconditionally re-blocking a
/// private-network IdP under the upstream context (issue #2380). With no
/// toggle set, behavior is identical to [`base_client_builder`]
/// (fail-closed), and cloud-metadata, loopback and link-local addresses
/// stay hard-blocked at connect time and across redirects regardless of
/// any toggle.
///
/// Requests carry `User-Agent: artifact-keeper/<version>`
/// ([`SSO_USER_AGENT`]): web application firewalls in front of identity
/// providers commonly refuse requests without one (#5036).
///
/// Every request is bounded by [`SSO_CONNECT_TIMEOUT`] and
/// [`SSO_REQUEST_TIMEOUT`] (#5485). Without them a stalled identity provider
/// (accepting the TCP connection and then never answering) held each SSO
/// login, callback and token exchange open until the global request timeout,
/// and a burst of logins tied up that many connections and tasks. A
/// per-request `RequestBuilder::timeout` still overrides the total for the
/// callers that want a tighter bound.
pub fn sso_client_builder() -> ClientBuilder {
    scoped_sso_client_builder(RedirectScope::AnyOrigin)
}

fn scoped_sso_client_builder(scope: RedirectScope) -> ClientBuilder {
    log_proxy_env();

    let guard = EnvProxyGuard::from_env(crate::api::validation::OutboundUrlContext::SsoDiscovery);
    let builder =
        plain_client_builder().redirect(ssrf_sso_redirect_policy(Some(guard.clone()), scope));
    let builder = without_idle_plain_http_proxy_connections(
        with_guarded_env_proxy(
            builder,
            &guard,
            crate::services::ssrf_dns::ssrf_guard_resolver_sso,
        ),
        &guard,
    );

    apply_custom_ca_cert(builder)
        .connect_timeout(SSO_CONNECT_TIMEOUT)
        .timeout(SSO_REQUEST_TIMEOUT)
}

/// Connect timeout of the SSO/OIDC-fetch client (#5485); the same 10 s the
/// large-object and proxy clients use.
pub const SSO_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Total per-request timeout of the SSO/OIDC-fetch client (#5485): connect,
/// headers and body of one discovery, token, JWKS or userinfo call. Identity
/// providers answer these in well under a second; 30 s leaves room for a slow
/// one while staying far below the global request timeout.
pub const SSO_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// The `User-Agent` the SSO/OIDC-fetch client sends (#5036).
pub const SSO_USER_AGENT: &str = DEFAULT_USER_AGENT;

/// Build and return a ready-to-use SSO/OIDC-fetch client (see
/// [`sso_client_builder`]).
///
/// Panics if the client cannot be built (should not happen in practice).
pub fn sso_client() -> reqwest::Client {
    sso_client_builder()
        .build()
        .expect("failed to build SSO HTTP client")
}

/// [`sso_client`] for the token request, which carries the client secret and
/// the authorization code in its body. A 307 or 308 repeats the body, so a
/// redirect is followed only on the same origin.
///
/// Panics if the client cannot be built (should not happen in practice).
pub fn credentialed_sso_client() -> reqwest::Client {
    scoped_sso_client_builder(RedirectScope::SameOrigin)
        .build()
        .expect("failed to build SSO token HTTP client")
}

/// Maximum bytes accepted from an OIDC/SSO identity-provider JSON response
/// (discovery document, token exchange, JWKS, userinfo). Real-world documents
/// are a few KB; the cap stops a malicious or compromised IdP from returning
/// a multi-hundred-MB body that a plain `reqwest .json()` would buffer
/// entirely into memory (memory-DoS, issue #2834).
pub const MAX_OIDC_RESPONSE_BYTES: usize = 512 * 1024;

/// Deserialize a JSON response body while enforcing a hard byte cap.
///
/// Unlike `reqwest::Response::json()`, which buffers however many bytes the
/// server chooses to send, this short-circuits on a `Content-Length` header
/// above `max_bytes` (without reading any of the body), and otherwise streams
/// the body chunk by chunk, erroring as soon as the accumulated size would
/// exceed the cap. Only the bounded bytes are then deserialized.
///
/// Returns the error as a `String` so each call site can wrap it in its own
/// error variant (`AppError::Internal`, `AppError::Authentication`, ...)
/// while keeping its existing message prefix.
pub async fn read_json_capped<T: serde::de::DeserializeOwned>(
    response: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<T, String> {
    let body = read_body_capped(response, max_bytes).await?;
    serde_json::from_slice(&body).map_err(|e| format!("invalid JSON in response body: {e}"))
}

/// The body-reading half of [`read_json_capped`]: the response bytes, or an
/// error once they would exceed `max_bytes`.
pub(crate) async fn read_body_capped(
    mut response: reqwest::Response,
    max_bytes: usize,
) -> std::result::Result<Vec<u8>, String> {
    if let Some(declared) = response.content_length() {
        if declared > max_bytes as u64 {
            return Err(format!(
                "response body of {declared} bytes exceeds the {max_bytes}-byte limit"
            ));
        }
    }

    let mut body: Vec<u8> = Vec::with_capacity(std::cmp::min(
        response.content_length().unwrap_or(8 * 1024) as usize,
        max_bytes,
    ));
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed to read response body: {e}"))?
    {
        if body.len() + chunk.len() > max_bytes {
            return Err(format!("response body exceeds the {max_bytes}-byte limit"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Longest prefix of a failed identity-provider response body written to the
/// server log.
const IDP_ERROR_SNIPPET_BYTES: usize = 512;

/// At most the first `limit` bytes of a response body (fewer when reading
/// fails part way); the rest is not read.
async fn read_body_prefix(mut response: reqwest::Response, limit: usize) -> Vec<u8> {
    let mut body = Vec::new();
    while body.len() < limit {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            _ => break,
        }
    }
    body.truncate(limit);
    body
}

/// A short, single-line, printable prefix of `body` for the server log.
fn idp_body_snippet(body: &[u8]) -> String {
    let end = body.len().min(IDP_ERROR_SNIPPET_BYTES);
    String::from_utf8_lossy(&body[..end])
        .chars()
        .map(|c| {
            // Control characters, line/paragraph separators and bidi
            // overrides would split or reorder the log line.
            if c.is_control()
                || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
            {
                ' '
            } else {
                c
            }
        })
        .collect()
}

/// Require a 2xx status from an identity-provider fetch (discovery, JWKS)
/// before its body is parsed (#5036). A WAF or proxy in front of the IdP
/// answers with an HTML error page, which used to surface as "invalid JSON".
///
/// On a non-2xx answer the status, `what` and a short body snippet go to the
/// server log, and the error names only `what` and the status: the snippet
/// never reaches a client-facing message.
pub async fn require_idp_success(
    response: reqwest::Response,
    what: &str,
) -> std::result::Result<reqwest::Response, String> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = read_body_prefix(response, IDP_ERROR_SNIPPET_BYTES).await;
    tracing::warn!(
        %status,
        body = %idp_body_snippet(&body),
        "{what} returned a non-success status"
    );
    Err(format!("{what} returned HTTP {status}"))
}

/// Read an identity-provider token-endpoint response as JSON (#5036).
///
/// OAuth error responses are JSON bodies on a 400 (`{"error": ...}`), which
/// the caller reports, so a non-2xx JSON body is returned like a 2xx one.
/// Only a non-2xx answer whose body is not JSON (a WAF or proxy error page)
/// fails here, and the error names only `what` and the status. A non-2xx
/// status is logged either way. The token request carries the client
/// credentials, so the body snippet is logged at debug level only.
pub async fn read_idp_token_response(
    response: reqwest::Response,
    what: &str,
) -> std::result::Result<serde_json::Value, String> {
    let status = response.status();
    let body = read_body_capped(response, MAX_OIDC_RESPONSE_BYTES).await?;
    let parsed = serde_json::from_slice::<serde_json::Value>(&body);
    if !status.is_success() {
        tracing::warn!(
            %status,
            json = parsed.is_ok(),
            "{what} returned a non-success status"
        );
        tracing::debug!(%status, body = %idp_body_snippet(&body), "{what} error body");
    }
    match parsed {
        Ok(value) => Ok(value),
        Err(e) if status.is_success() => Err(format!("invalid JSON in response body: {e}")),
        Err(_) => Err(format!("{what} returned HTTP {status}")),
    }
}

/// Load operator-provided custom CA certificate(s) (`CUSTOM_CA_CERT_PATH`)
/// into the builder when configured. Shared by every client builder so the
/// private-CA handling is identical and lives in one place.
fn apply_custom_ca_cert(mut builder: ClientBuilder) -> ClientBuilder {
    // apply_custom_ca_cert runs on every client build (many per request, e.g.
    // /health's Trivy sub-check), so logging the result per build floods the
    // logs. Log once for the process lifetime instead, mirroring log_proxy_env.
    // Applies to the warn arms too: a misconfigured path is the louder flood.
    use std::sync::Once;
    static LOG_ONCE: Once = Once::new();
    if let Ok(ca_path) = std::env::var("CUSTOM_CA_CERT_PATH") {
        match std::fs::read(&ca_path) {
            Ok(pem_bytes) => match Certificate::from_pem_bundle(&pem_bytes) {
                Ok(certs) => {
                    let count = certs.len();
                    for cert in certs {
                        builder = builder.add_root_certificate(cert);
                    }
                    // count == 0 (a valid-but-empty bundle) still logs, so the
                    // "loaded nothing" case stays visible at info.
                    LOG_ONCE.call_once(|| {
                        tracing::info!(path = %ca_path, count, "Loaded custom CA certificate(s)");
                    });
                }
                Err(e) => {
                    LOG_ONCE.call_once(|| {
                        tracing::warn!(path = %ca_path, error = %e, "Failed to parse CA certificate(s)");
                    });
                }
            },
            Err(e) => {
                LOG_ONCE.call_once(|| {
                    tracing::warn!(path = %ca_path, error = %e, "Failed to read custom CA certificate file");
                });
            }
        }
    }

    builder
}

/// Return a client builder suitable for large storage data-plane transfers.
///
/// This intentionally avoids [`ClientBuilder::timeout`], which is a total
/// request deadline and can abort healthy multi-GB uploads or downloads.
/// Instead it sets a `connect_timeout` plus a `read_timeout` that bounds
/// inactivity while *reading the response*. Note that `read_timeout` does not
/// bound time spent streaming a large request *body*, so a stalled upstream
/// that stops reading an upload is governed only by `connect_timeout` and
/// connection-level (TCP) behavior, not by this timeout.
///
/// It sends no `Referer`: a request URL can be a signed URL, and after a
/// redirect the header would give it to the next host.
pub fn large_object_client_builder(allow_http: bool) -> ClientBuilder {
    base_client_builder()
        .connect_timeout(Duration::from_secs(10))
        .read_timeout(Duration::from_secs(30))
        .https_only(!allow_http)
        .referer(false)
}

/// Return a client builder for synchronous server-side copies, such as Azure
/// Put Blob From URL.
///
/// The storage service performs the whole copy before it sends a single
/// response byte, so read inactivity is the copy's duration. The 30-second
/// `read_timeout` of [`large_object_client_builder`] therefore aborts any copy
/// that takes longer, even though the service is still working. This builder
/// sets no read timeout. The caller MUST bound each request with
/// [`reqwest::RequestBuilder::timeout`], sized to the bytes being copied.
///
/// The copy names its source with a credential in `x-ms-copy-source` or
/// `x-ms-copy-source-authorization`, so a redirect is followed only on the
/// same origin ([`credentialed_client_builder`]).
pub fn server_side_copy_client_builder(allow_http: bool) -> ClientBuilder {
    credentialed_client_builder()
        .connect_timeout(Duration::from_secs(10))
        .https_only(!allow_http)
}

/// Build and return a ready-to-use [`reqwest::Client`] with custom CA
/// certificates and proxy support.
///
/// Panics if the client cannot be built (should not happen in practice).
pub fn default_client() -> reqwest::Client {
    base_client_builder()
        .build()
        .expect("failed to build default HTTP client")
}

/// Default connect timeout (seconds) for the remote-instance proxy client.
const DEFAULT_PROXY_CONNECT_TIMEOUT_SECS: u64 = 10;
/// Default read-inactivity timeout (seconds) for the remote-instance proxy
/// client.
const DEFAULT_PROXY_READ_TIMEOUT_SECS: u64 = 30;

/// Build a [`reqwest::Client`] for the **remote-instance management proxy**
/// (`/api/v1/instances/:id/proxy/*`).
///
/// Same SSRF trust class, redirect policy and plaintext/HTTP semantics as
/// [`default_client`] — the proxy target is user-influenceable, so it stays
/// fail-closed and is deliberately NOT switched to [`large_object_client_builder`],
/// which would force `https_only` and change the existing behavior. The only
/// addition is a `connect_timeout` plus a `read_timeout` that bounds inactivity
/// while reading the upstream response, so a slow-loris / endless upstream
/// cannot pin a worker task indefinitely. Both are env-tunable via
/// `REMOTE_PROXY_CONNECT_TIMEOUT_SECS` and `REMOTE_PROXY_READ_TIMEOUT_SECS`.
pub fn proxy_client() -> reqwest::Client {
    let connect_secs = std::env::var("REMOTE_PROXY_CONNECT_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_PROXY_CONNECT_TIMEOUT_SECS);
    static WARN_ONCE: std::sync::Once = std::sync::Once::new();
    WARN_ONCE.call_once(|| {
        crate::services::env_proxy_guard::warn_if_connect_timeout_cuts_lookup(
            "REMOTE_PROXY_CONNECT_TIMEOUT_SECS",
            Duration::from_secs(connect_secs),
        );
    });
    let read_secs = std::env::var("REMOTE_PROXY_READ_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(DEFAULT_PROXY_READ_TIMEOUT_SECS);
    base_client_builder()
        .connect_timeout(Duration::from_secs(connect_secs))
        .read_timeout(Duration::from_secs(read_secs))
        .build()
        .expect("failed to build remote-instance proxy HTTP client")
}

/// Route `builder` through the environment proxy behind `guard`, checking
/// each new connection's destination (#5459), with the trust class's SSRF
/// resolver for direct connections and the proxy's own name.
fn with_guarded_env_proxy(
    builder: ClientBuilder,
    guard: &EnvProxyGuard,
    resolver: fn() -> std::sync::Arc<dyn reqwest::dns::Resolve>,
) -> ClientBuilder {
    builder
        .proxy(guard.reqwest_proxy())
        .connector_layer(guard.layer())
        .dns_resolver(resolver())
}

/// Keep no idle connections when plain-HTTP requests are forward-proxied:
/// such a connection is pooled per destination and reused without passing
/// the connector layer's check again. For the low-volume webhook and SSO
/// clients, whose requests do not go through the upstream send path's
/// per-request check (#5459).
fn without_idle_plain_http_proxy_connections(
    builder: ClientBuilder,
    guard: &EnvProxyGuard,
) -> ClientBuilder {
    if guard.proxies_plain_http() {
        builder.pool_max_idle_per_host(0)
    } else {
        builder
    }
}

/// Redirect policy that re-runs the SSRF allow-list on every hop. An
/// upstream returning `302 Location: http://[::ffff:127.0.0.1]/` would
/// otherwise defeat the entry-point validator. Caps at
/// [`MAX_REDIRECTS`] hops so a redirect loop cannot tie up a worker.
fn ssrf_redirect_policy(guard: Option<EnvProxyGuard>) -> Policy {
    upstream_redirect_policy(guard, RedirectScope::AnyOrigin)
}

/// [`ssrf_redirect_policy`], following redirects only within `scope`.
fn upstream_redirect_policy(guard: Option<EnvProxyGuard>, scope: RedirectScope) -> Policy {
    scoped_ssrf_redirect_policy(
        crate::api::validation::is_blocked_url,
        guard,
        "http-client redirect",
        "upstream",
        scope,
    )
}

/// Redirect policy for the trusted internal-service clients (#2389). Same
/// per-hop SSRF re-check as [`ssrf_redirect_policy`], but uses the
/// trusted-internal block-list so a redirect to a private address is allowed
/// while a redirect that pivots to a cloud-metadata / loopback / link-local
/// target is still refused. Follows redirects only within `scope`.
fn ssrf_internal_redirect_policy(guard: Option<EnvProxyGuard>, scope: RedirectScope) -> Policy {
    scoped_ssrf_redirect_policy(
        crate::api::validation::is_blocked_url_internal,
        guard,
        "internal-service redirect",
        "internal",
        scope,
    )
}

/// Redirect policy for webhook-delivery clients (#2380). Same per-hop SSRF
/// re-check as [`ssrf_redirect_policy`], but in the webhook trust class so
/// a redirect hop honors `WEBHOOK_ALLOW_PRIVATE_IPS` /
/// `AK_SSRF_ALLOW_PRIVATE_CIDRS` while metadata / loopback / link-local
/// pivots are still refused.
fn ssrf_webhook_redirect_policy(guard: Option<EnvProxyGuard>) -> Policy {
    scoped_ssrf_redirect_policy(
        crate::api::validation::is_blocked_url_webhook,
        guard,
        "webhook redirect",
        "webhook",
        RedirectScope::SameOrigin,
    )
}

/// Redirect policy for SSO/OIDC-fetch clients (#2380). Same per-hop SSRF
/// re-check as [`ssrf_redirect_policy`], but in the SSO trust class so a
/// redirect hop honors `SSO_ALLOW_PRIVATE_IPS` /
/// `AK_SSRF_ALLOW_PRIVATE_CIDRS` while metadata / loopback / link-local
/// pivots are still refused. Follows redirects only within `scope`.
fn ssrf_sso_redirect_policy(guard: Option<EnvProxyGuard>, scope: RedirectScope) -> Policy {
    scoped_ssrf_redirect_policy(
        crate::api::validation::is_blocked_url_sso,
        guard,
        "sso redirect",
        "sso",
        scope,
    )
}

/// The address check a redirect policy runs on each hop. The function selects
/// the trust class.
type BlockCheck = fn(&reqwest::Url) -> Option<crate::api::validation::BlockReason>;

/// Which redirects a client follows, once the address policy admits them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RedirectScope {
    /// Any allowed address.
    AnyOrigin,
    /// Only hops that stay on the origin (see [`leaves_origin`]). Any other
    /// hop ends the request with the 3xx response.
    SameOrigin,
}

/// Whether a redirect from `from` to `to` leaves the origin a credential was
/// sent to: another scheme, host or port. The one exception is the same host
/// moving from `http` to `https` on the default ports, the usual upgrade
/// redirect.
pub(crate) fn leaves_origin(from: &reqwest::Url, to: &reqwest::Url) -> bool {
    if from.host_str() != to.host_str() {
        return true;
    }
    let upgrade = from.scheme() == "http"
        && to.scheme() == "https"
        && from.port().is_none()
        && to.port().is_none();
    !upgrade
        && (from.scheme() != to.scheme()
            || from.port_or_known_default() != to.port_or_known_default())
}

/// The location `response` redirects to when that is another origin: the hop
/// a [`credentialed_client_builder`] client does not follow. `None` for any
/// other response.
pub(crate) fn redirect_to_another_origin(response: &reqwest::Response) -> Option<reqwest::Url> {
    if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = response.headers().get(reqwest::header::LOCATION)?;
    let next = response.url().join(location.to_str().ok()?).ok()?;
    leaves_origin(response.url(), &next).then_some(next)
}

/// Shared redirect-policy body: re-run `is_blocked` on every hop and refuse
/// the request if it returns a block reason, capping at [`MAX_REDIRECTS`].
/// The `is_blocked` fn selects the trust class (upstream vs trusted-internal).
/// A hop the environment proxy behind `guard` would carry is checked in the
/// guard's trust class with a lookup failure refused, since the proxy
/// resolves the host on its own (#5459). An allowed hop outside `scope` is
/// not followed.
fn scoped_ssrf_redirect_policy(
    is_blocked: BlockCheck,
    guard: Option<EnvProxyGuard>,
    context_label: &'static str,
    surface: &'static str,
    scope: RedirectScope,
) -> Policy {
    Policy::custom(move |attempt| {
        let blocked = match &guard {
            Some(g) if g.proxies(attempt.url()) => g.check_redirect(attempt.url()),
            _ => is_blocked(attempt.url()),
        };
        if let Some(reason) = blocked {
            tracing::warn!(
                target: "security",
                redirect_url = %attempt.url(),
                reason = reason.metric_label(),
                cause = reason.unresolved_cause().map(tracing::field::display),
                "blocking redirect to disallowed address"
            );
            crate::services::metrics_service::record_outbound_url_blocked(
                reason.metric_label(),
                context_label,
            );
            crate::services::metrics_service::record_ssrf_block(surface);
            return attempt.error(format!(
                "redirect target {}",
                crate::services::ssrf_refusal::REDIRECT_REFUSAL_PHRASE
            ));
        }
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many redirects");
        }
        if scope == RedirectScope::SameOrigin
            && attempt
                .previous()
                .last()
                .is_none_or(|from| leaves_origin(from, attempt.url()))
        {
            // The origin only: a path or query can hold a token.
            let target = attempt.url().origin().ascii_serialization();
            if surface == "webhook" {
                tracing::warn!(
                    context = context_label,
                    %target,
                    "not following a redirect to another origin; set the webhook to its final URL"
                );
            } else {
                tracing::debug!(
                    context = context_label,
                    %target,
                    "not following a redirect to another origin"
                );
            }
            return attempt.stop();
        }
        attempt.follow()
    })
}

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::{
        base_client_builder, default_client, internal_service_client_builder,
        large_object_client_builder, sso_client_builder, webhook_client_builder,
        SSO_CONNECT_TIMEOUT, SSO_REQUEST_TIMEOUT,
    };
    use std::io::Write;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Build a client for the tests in this module that talk to a loopback or
    /// wiremock listener, immune to a process-wide proxy env (#3377).
    ///
    /// `reqwest` reads `HTTP_PROXY`/`NO_PROXY` at client-BUILD time, and
    /// `std::env::set_var` is process-wide. Under `cargo test`'s
    /// single-process, multi-threaded runner a sibling test that briefly sets
    /// `HTTP_PROXY` (see `test_configured_proxy_host_is_exempted_from_guard`,
    /// which also clears `NO_PROXY`, removing the usual loopback exemption)
    /// captured every client built in that window — including the ones aimed
    /// at a test's own listener, which then never received the request.
    /// `no_proxy()` makes that structurally impossible instead of relying on
    /// every call site remembering to take `PROXY_ENV_LOCK`.
    ///
    /// This is only correct because every user targets a listener the test
    /// itself started. A test that exercises proxy routing must NOT use it.
    fn loopback_test_client() -> reqwest::Client {
        loopback_client_from(reqwest::Client::builder())
    }

    /// The proxy-clearing step of [`loopback_test_client`], split out so it can
    /// be exercised against a builder that carries a proxy
    /// (`test_loopback_client_is_not_captured_by_a_proxy_3377`). `no_proxy()`
    /// both clears the proxies configured so far and turns off reqwest's
    /// system/environment proxy detection, which is what makes the result
    /// independent of whatever a concurrent test has put in the process env.
    fn loopback_client_from(builder: reqwest::ClientBuilder) -> reqwest::Client {
        builder
            .no_proxy()
            .build()
            .expect("build proxy-immune loopback test client")
    }

    /// Build a client while [`PROXY_ENV_LOCK`] is held, excluding the build
    /// from the process-wide `HTTP_PROXY` window
    /// `test_configured_proxy_host_is_exempted_from_guard` opens (#3377).
    ///
    /// For the tests that assert the SSRF resolver REFUSES a loopback host,
    /// `no_proxy()` is not enough. The leaked proxy env reaches a second
    /// consumer: the SSRF DNS resolver parses the SAME variables to build its
    /// proxy-host exempt-set (#2570). A resolver constructed inside that window
    /// exempts `localhost`, so the loopback hard-block under test stops firing
    /// and the listener accepts a connection it must never receive — a red
    /// security control that is in fact intact. Disabling reqwest's proxy
    /// routing cannot undo that; only building outside the window can.
    ///
    /// The closure must construct the builder AND build it: the exempt-set is
    /// read when the BUILDER is constructed, not at `.build()`. It runs under a
    /// synchronous `std` mutex, so it must not `.await`.
    fn build_client_outside_proxy_env_window(
        build: impl FnOnce() -> reqwest::Client,
    ) -> reqwest::Client {
        let _proxy_env_guard = PROXY_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        build()
    }

    /// Join a spawned loopback-server task under a wall-clock bound (#3377).
    ///
    /// These server tasks block on `listener.accept()`, which never returns if
    /// the request under test was routed somewhere else. Awaiting the handle
    /// bare turned that into an INDEFINITE hang of the whole test binary — the
    /// symptom reported in #3377 — rather than a failing test. The bound is
    /// generous (a loaded CI run is slow) but finite, so a miswired test fails
    /// with a diagnosis instead of wedging the suite.
    async fn join_loopback_server(server: tokio::task::JoinHandle<()>) {
        match tokio::time::timeout(Duration::from_secs(30), server).await {
            Ok(joined) => {
                joined.expect("loopback server task panicked");
            }
            Err(_) => panic!(
                "the loopback server task never finished: the request under test never \
                 reached this test's own listener (a process-wide HTTP_PROXY leaked from \
                 a concurrent test is the usual cause -- see #3377)"
            ),
        }
    }

    #[test]
    fn test_default_client_builds_successfully() {
        let _client = default_client();
    }

    #[test]
    fn test_base_client_builder_builds_successfully() {
        let _client = base_client_builder().build().unwrap();
    }

    #[test]
    fn test_base_client_builder_no_env() {
        // With no env var set, should return a working builder
        std::env::remove_var("CUSTOM_CA_CERT_PATH");
        let client = base_client_builder().build();
        assert!(client.is_ok());
    }

    #[test]
    fn test_base_client_builder_with_valid_cert() {
        let mut tmp = tempfile::NamedTempFile::new().unwrap();
        // Valid self-signed CA cert generated with:
        // openssl req -x509 -newkey rsa:2048 -nodes -keyout /dev/null -days 365 -subj "/CN=Test CA"
        write!(
            tmp,
            "-----BEGIN CERTIFICATE-----\n\
             MIIDBTCCAe2gAwIBAgIULDO9ZudtvjOpTzI11LEMDEsxdb0wDQYJKoZIhvcNAQEL\n\
             BQAwEjEQMA4GA1UEAwwHVGVzdCBDQTAeFw0yNjAzMDUxODQwNDJaFw0yNzAzMDUx\n\
             ODQwNDJaMBIxEDAOBgNVBAMMB1Rlc3QgQ0EwggEiMA0GCSqGSIb3DQEBAQUAA4IB\n\
             DwAwggEKAoIBAQC3M1eha4KpGf93bVk2peeCrhtp0QFeudqA08CwbiSLU/KeWPTu\n\
             1gXRyO504/LlQ8FqJ+kvUDYUsX2bqwigcTFpOSNiX/Ms3NY5T1yHUaH4UdtPCrPC\n\
             1K/ag7gQa59gvp1mzLawWKCvHJo+hsFIFbvu9vu1Dk2fNDs3FeGsmk2pZcuObtkR\n\
             6z4zfVhhlyIN93fiDYZMKeOoZ9yPcnIbRV3NXGBU+AjHgcMex7ixt9KR7OkKIuy9\n\
             0KqDCNTF1V1aJqmgwx+RySjc9r9JJbsW1DVjms+k0MvRv6DOzWYG3AmcOMalaD37\n\
             tfm+pyzfiSwJz+QTWmYGoS/HqFf+88gn74b1AgMBAAGjUzBRMB0GA1UdDgQWBBRE\n\
             yfyJHG9n6xslh6aNFDGPzBunMjAfBgNVHSMEGDAWgBREyfyJHG9n6xslh6aNFDGP\n\
             zBunMjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQCg+qWepnd/\n\
             Ej7bE1cpXiSbhJhdoW/WE+AZod2taDta3BBrU6YU6K/KcbHD2wnyIY94P20XzbiI\n\
             YvlPxjY1eRbF1L/xEdHDweHnbLEQbu9M6rGbM9OD/2l1NN9rLBO1Bli+a7oi3C0P\n\
             k0Dfw/Ta0JUGggDG2y8mIqMhmh+yFZ04cWm+H+LNvDN8hfzYfFjUrmNPnwlnfAyv\n\
             iuc0yrPUPsb/RduVhnG5hlSezelJS4yqRQFj5ltfW+7ZWZwZZu4IV+HqZhcuIKQl\n\
             PT07CcV5QhaQZgfZPPaK3d2B877i3/VABan4hqhvUevK5ddhkXI+QrEn5bS+lhIO\n\
             n+W4ozi64uyI\n\
             -----END CERTIFICATE-----"
        )
        .unwrap();
        tmp.flush().unwrap();

        std::env::set_var("CUSTOM_CA_CERT_PATH", tmp.path().to_str().unwrap());
        let client = base_client_builder().build();
        assert!(client.is_ok());
        std::env::remove_var("CUSTOM_CA_CERT_PATH");
    }

    #[test]
    fn test_base_client_builder_missing_file() {
        std::env::set_var("CUSTOM_CA_CERT_PATH", "/nonexistent/cert.pem");
        // Should not panic, just warn and return a working builder
        let client = base_client_builder().build();
        assert!(client.is_ok());
        std::env::remove_var("CUSTOM_CA_CERT_PATH");
    }

    /// Regression test for the SSRF redirect-follow bypass: any redirect
    /// hop pointing at a blocked address must abort the request, not
    /// silently follow. A bare `reqwest::Client` would tolerate such a
    /// redirect; the policy installed by `base_client_builder` must not.
    #[tokio::test]
    async fn test_redirect_to_blocked_ip_is_refused() {
        // Spin up a tiny TCP listener that always returns
        // `302 Location: http://[::ffff:127.0.0.1]/` and tear down
        // after one connection.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            // Accept one connection, ignore the request, send a 302 to
            // an SSRF-bypass target. The client should refuse to
            // follow.
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 302 Found\r\n\
                          Location: http://[::ffff:127.0.0.1]/admin\r\n\
                          Content-Length: 0\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .await;
            }
        });

        // `no_proxy()`: this test asserts on the REDIRECT policy, and its entry
        // hop must reach the loopback listener above. A process-wide
        // `HTTP_PROXY` leaked by a concurrent test would otherwise route the
        // request away from it (#3377). Proxy configuration is orthogonal to
        // the redirect policy under test.
        let client = base_client_builder().no_proxy().build().unwrap();
        let url = format!("http://127.0.0.1:{}/start", addr.port());
        // Bypassing `validate_outbound_url` deliberately — this test
        // exercises the redirect policy specifically. A request that
        // starts at 127.0.0.1 and is refused for THAT reason wouldn't
        // tell us anything about redirect protection. To target only
        // the redirect path, point at the listener and assert the
        // failure mentions the redirect.
        let result = client.get(&url).send().await;

        // Drain the server task.
        join_loopback_server(server).await;

        let err = result.expect_err("redirect to ::ffff:127.0.0.1 must be refused");
        assert!(
            err.to_string().contains("SSRF") || err.is_redirect(),
            "expected redirect-rejection error, got: {err}"
        );
    }

    /// Pins the reqwest behavior the GitHub-Releases proxy path depends on
    /// (mise/aqua mirroring, docs/mise-aqua.md): a followed redirect that
    /// changes origin must NOT carry the `Authorization` header to the new
    /// origin. GitHub 302s release-asset downloads to S3-signed
    /// `objects.githubusercontent.com` URLs, which both reject requests that
    /// carry `Authorization` and must never see a configured upstream GitHub
    /// PAT. reqwest strips sensitive headers on cross-origin hops itself; this
    /// test fails loudly if a future reqwest upgrade changes that, through the
    /// same custom-policy code path production uses.
    ///
    /// The production policy hard-blocks loopback redirect hops (Upstream
    /// trust class), so this test builds its client via
    /// `scoped_ssrf_redirect_policy` with a no-block stub: the subject here is
    /// header handling on a FOLLOWED hop, not hop admission. The two
    /// listeners bind different ports, which reqwest treats as a different
    /// origin — the same trigger as the github.com → S3 host change.
    #[tokio::test]
    async fn test_cross_origin_redirect_strips_authorization() {
        use tokio::net::TcpListener;

        async fn read_head(sock: &mut tokio::net::TcpStream) -> String {
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap_or(0);
            String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase()
        }

        // Final hop: reports whether the request still carried Authorization.
        let dest = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dest_port = dest.local_addr().unwrap().port();
        let (dest_tx, dest_rx) = tokio::sync::oneshot::channel::<bool>();
        let dest_server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = dest.accept().await {
                let head = read_head(&mut sock).await;
                let _ = dest_tx.send(head.contains("authorization:"));
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Length: 5\r\n\
                          Connection: close\r\n\r\nasset",
                    )
                    .await;
            }
        });

        // Entry hop: must see the Authorization header, then 302 cross-port.
        let entry = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entry_port = entry.local_addr().unwrap().port();
        let (entry_tx, entry_rx) = tokio::sync::oneshot::channel::<bool>();
        let entry_server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = entry.accept().await {
                let head = read_head(&mut sock).await;
                let _ = entry_tx.send(head.contains("authorization:"));
                let response = format!(
                    "HTTP/1.1 302 Found\r\n\
                     Location: http://127.0.0.1:{dest_port}/asset\r\n\
                     Content-Length: 0\r\n\
                     Connection: close\r\n\r\n"
                );
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });

        let client = loopback_client_from(reqwest::Client::builder().redirect(
            super::scoped_ssrf_redirect_policy(
                |_| None,
                None,
                "test redirect",
                "upstream",
                super::RedirectScope::AnyOrigin,
            ),
        ));
        let response = client
            .get(format!("http://127.0.0.1:{entry_port}/start"))
            .header(reqwest::header::AUTHORIZATION, "Bearer test-pat")
            .send()
            .await
            .expect("redirect chain should complete");
        let body = response.text().await.expect("read final body");

        join_loopback_server(entry_server).await;
        join_loopback_server(dest_server).await;

        assert_eq!(body, "asset", "final hop body must be served");
        assert!(
            entry_rx.await.expect("entry hop must report"),
            "the entry hop must receive the Authorization header (otherwise \
             this test proves nothing)"
        );
        assert!(
            !dest_rx.await.expect("final hop must report"),
            "Authorization leaked across a cross-origin redirect hop: a \
             configured upstream PAT would reach objects.githubusercontent.com"
        );
    }

    /// A hostname resolving to a blocked IP must be refused at DNS time, not
    /// connected to. `localhost` resolves to 127.0.0.1/::1 (blocked).
    ///
    /// This test is deliberately discriminating: a plain "connection
    /// refused" (e.g. nothing listening on the port) also satisfies
    /// `err.is_connect()`, so an assertion on the error alone would pass
    /// even if `.dns_resolver(...)` were removed from `base_client_builder`
    /// entirely (a false negative). To rule that out, we bind a *real*
    /// listener on `127.0.0.1` and target it via `localhost:{port}` — an
    /// unprotected client WOULD successfully connect to this listener, so
    /// asserting the listener never receives a connection is what actually
    /// proves the resolver blocked the request rather than merely finding
    /// nothing to talk to.
    #[tokio::test]
    async fn test_client_refuses_host_resolving_to_blocked_ip() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let port = listener.local_addr().expect("local addr").port();

        // Bound the request with a short timeout: `base_client_builder`
        // itself sets no total request timeout, and this test's listener
        // never writes an HTTP response. If the resolver regressed and the
        // client actually connected, `.send().await` would otherwise hang
        // forever waiting on a response that never arrives, hanging the
        // test (and CI) instead of failing it. With the resolver correctly
        // in place, rejection happens at the DNS stage well within this
        // bound, so the timeout never fires on the passing path.
        // Built outside the proxy-env window: this test asserts the SSRF
        // resolver refuses `localhost`, and a resolver built while a
        // concurrent test's `HTTP_PROXY` is set exempts that very host
        // (#2570), so the block under test stops firing (#3377).
        let client = build_client_outside_proxy_env_window(|| {
            base_client_builder()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap()
        });
        let url = format!("http://localhost:{port}/");
        let err = client
            .get(&url)
            .send()
            .await
            .expect_err("host resolving to a blocked IP must be refused");
        // A DNS/connect-layer rejection (not a live HTTP response).
        assert!(
            err.is_connect()
                || err.is_request()
                || err.to_string().to_lowercase().contains("ssrf")
                || err.to_string().to_lowercase().contains("block"),
            "expected resolver rejection, got: {err}"
        );

        // Discriminating check: the listener must never have accepted a
        // connection. If the resolver were not wired in (or removed), the
        // client would successfully connect to 127.0.0.1:{port} via
        // `localhost`, and this would find a pending connection instead of
        // timing out.
        let accept_result =
            tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(
            accept_result.is_err(),
            "listener must never accept a connection; the SSRF resolver should have \
             blocked the request before any TCP connection was attempted, but a \
             connection was accepted: {accept_result:?}"
        );
    }

    /// The trusted internal-service client (#2389) relaxes the private-IP
    /// gate for operator-configured endpoints, but the loopback / metadata
    /// hard-blocks must NOT be relaxed: a host resolving to 127.0.0.1 must
    /// still be refused before any TCP connection is made. Mirrors the
    /// discriminating listener assertion used for `base_client_builder`.
    #[tokio::test]
    async fn test_internal_client_still_refuses_loopback_host() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let port = listener.local_addr().expect("local addr").port();

        // Built outside the proxy-env window for the same reason as
        // `test_client_refuses_host_resolving_to_blocked_ip` (#3377).
        let client = build_client_outside_proxy_env_window(|| {
            internal_service_client_builder()
                .timeout(Duration::from_secs(2))
                .build()
                .unwrap()
        });
        let url = format!("http://localhost:{port}/");
        let err = client
            .get(&url)
            .send()
            .await
            .expect_err("internal client must still refuse a loopback host");
        assert!(
            err.is_connect()
                || err.is_request()
                || err.to_string().to_lowercase().contains("ssrf")
                || err.to_string().to_lowercase().contains("block"),
            "expected resolver rejection, got: {err}"
        );

        let accept_result =
            tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
        assert!(
            accept_result.is_err(),
            "internal client must never connect to a loopback listener: {accept_result:?}"
        );
    }

    /// #5485: the SSO client carries both a connect and a total timeout, so
    /// a stalled identity provider cannot pin a login until the global
    /// request timeout. `ClientBuilder`'s `Debug` lists only the timeouts that
    /// were set, which is what this reads.
    #[test]
    fn test_sso_client_builder_sets_connect_and_request_timeouts_5485() {
        let debug = format!("{:?}", sso_client_builder());
        assert!(
            debug.contains(&format!("connect_timeout: {SSO_CONNECT_TIMEOUT:?}")),
            "SSO client has no connect timeout: {debug}"
        );
        assert!(
            debug.contains(&format!(" timeout: {SSO_REQUEST_TIMEOUT:?}")),
            "SSO client has no request timeout: {debug}"
        );
        assert!(SSO_CONNECT_TIMEOUT <= SSO_REQUEST_TIMEOUT);
    }

    #[test]
    fn test_webhook_and_sso_client_builders_build_successfully() {
        assert!(webhook_client_builder().build().is_ok());
        assert!(sso_client_builder().build().is_ok());
    }

    /// The webhook and SSO clients (#2380) gate the private-IP class on
    /// their per-surface toggles, but the loopback / metadata hard-blocks
    /// must NOT be relaxed even when the toggles are enabled: a host
    /// resolving to 127.0.0.1 must still be refused before any TCP
    /// connection is made. Mirrors the discriminating listener assertion
    /// used for `base_client_builder` / `internal_service_client_builder`.
    #[tokio::test]
    async fn test_webhook_and_sso_clients_still_refuse_loopback_host() {
        use tokio::net::TcpListener;

        // Enabling the toggles makes this test discriminating: it proves
        // the hard-block holds in the MOST permissive configuration, not
        // merely that the default-deny path fired.
        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "true");
        std::env::set_var("SSO_ALLOW_PRIVATE_IPS", "true");

        // The BUILDERS are constructed inside the locked window below, not
        // here: each one installs an SSRF resolver whose proxy-host exempt-set
        // is parsed from the process env at construction (#2570/#3377), so
        // building the pair up front would put them right back in the race.
        for make_builder in [
            webhook_client_builder as fn() -> reqwest::ClientBuilder,
            sso_client_builder as fn() -> reqwest::ClientBuilder,
        ] {
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind test listener");
            let port = listener.local_addr().expect("local addr").port();

            // Built outside the proxy-env window for the same reason as
            // `test_client_refuses_host_resolving_to_blocked_ip` (#3377).
            let client = build_client_outside_proxy_env_window(|| {
                make_builder()
                    .timeout(Duration::from_secs(2))
                    .build()
                    .unwrap()
            });
            let url = format!("http://localhost:{port}/");
            let err = client
                .get(&url)
                .send()
                .await
                .expect_err("webhook/sso client must still refuse a loopback host");
            assert!(
                err.is_connect()
                    || err.is_request()
                    || err.to_string().to_lowercase().contains("ssrf")
                    || err.to_string().to_lowercase().contains("block"),
                "expected resolver rejection, got: {err}"
            );

            let accept_result =
                tokio::time::timeout(Duration::from_millis(200), listener.accept()).await;
            assert!(
                accept_result.is_err(),
                "webhook/sso client must never connect to a loopback listener even with \
                 its private-IP toggle enabled: {accept_result:?}"
            );
        }

        std::env::remove_var("WEBHOOK_ALLOW_PRIVATE_IPS");
        std::env::remove_var("SSO_ALLOW_PRIVATE_IPS");
    }

    /// A webhook-client redirect hop that pivots onto the cloud-metadata
    /// endpoint must be refused even with the webhook private-IP toggle
    /// enabled — the per-hop redirect re-check uses the webhook trust
    /// class, whose hard-blocks are toggle-independent (#2380).
    #[tokio::test]
    async fn test_webhook_client_refuses_redirect_to_metadata() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "true");

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 302 Found\r\n\
                          Location: http://169.254.169.254/latest/meta-data\r\n\
                          Content-Length: 0\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .await;
            }
        });

        // The entry hop targets the loopback listener by IP literal, which
        // never consults the DNS resolver (and the redirect policy fires
        // only on redirect hops) — this test exercises the redirect policy
        // specifically, mirroring `test_redirect_to_blocked_ip_is_refused`.
        // `no_proxy()` for the same reason as
        // `test_redirect_to_blocked_ip_is_refused`: the entry hop must reach
        // this test's own loopback listener (#3377).
        let client = webhook_client_builder()
            .no_proxy()
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let url = format!("http://127.0.0.1:{}/start", addr.port());
        let result = client.post(&url).send().await;

        join_loopback_server(server).await;
        std::env::remove_var("WEBHOOK_ALLOW_PRIVATE_IPS");

        let err = result.expect_err("redirect to the metadata endpoint must be refused");
        assert!(
            err.to_string().contains("SSRF") || err.is_redirect(),
            "expected redirect-rejection error, got: {err}"
        );
    }

    /// The clock starts UNPAUSED here (#2974): under `start_paused = true`
    /// the very first `advance()` raced the real loopback TCP handshake —
    /// the handshake progresses in wall-clock time while `connect_timeout`
    /// is measured in virtual time, so jumping the clock 20s could expire
    /// the 10s connect timeout before the socket ever became writable
    /// (deterministic on some platforms). Instead, the connect and the
    /// response headers complete under real time; only then is the clock
    /// paused and advanced, so the sole outstanding timers are the server's
    /// mid-body delay and any total timeout the builder might (wrongly)
    /// apply — which is exactly what this test exists to detect.
    #[tokio::test]
    async fn test_large_object_client_builder_does_not_apply_total_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test server");
        let url = format!("http://{}", listener.local_addr().expect("local addr"));
        let (body_finished_tx, body_finished_rx) = tokio::sync::oneshot::channel::<()>();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept request");
            let mut received = Vec::new();
            let mut buf = [0_u8; 1024];
            loop {
                let n = socket.read(&mut buf).await.expect("read request");
                assert_ne!(n, 0, "client closed before request headers");
                received.extend_from_slice(&buf[..n]);
                if received.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }

            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nO")
                .await
                .expect("write first byte");
            tokio::time::sleep(Duration::from_secs(20)).await;
            socket.write_all(b"K").await.expect("write second byte");
            body_finished_tx.send(()).expect("signal body finished");
        });

        // `no_proxy()` rather than serializing against
        // `test_configured_proxy_host_is_exempted_from_guard`, which briefly
        // sets a process-wide `HTTP_PROXY` while building its own client: a
        // lock only helps while every call site remembers to take it, and this
        // round-trip must reach the test's own listener (#3377).
        let client = build_client_outside_proxy_env_window(|| {
            large_object_client_builder(true)
                .no_proxy()
                .build()
                .expect("build large-object client")
        });
        let (headers_received_tx, headers_received_rx) = tokio::sync::oneshot::channel::<()>();
        let request = tokio::spawn(async move {
            let response = client
                .post(&url)
                .body("request body")
                .send()
                .await
                .expect("send request");
            // Response headers are in: connect (and its timeout timer) are
            // fully behind us, under real time. Tell the test it is now safe
            // to pause the clock and jump past the server's mid-body delay.
            headers_received_tx
                .send(())
                .expect("signal headers received");
            response.bytes().await.expect("read response")
        });

        headers_received_rx
            .await
            .expect("request task reached response headers");
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(20)).await;
        // `advance` makes the server's sleep ready but does not guarantee the
        // server task runs before the request task. Wait for the second byte to
        // be written so Tokio cannot auto-advance to the client's 30-second
        // read-inactivity timeout first under a heavily loaded full test run.
        body_finished_rx
            .await
            .expect("server finished response body");
        // The loopback write has completed, but client-side socket readiness is
        // delivered by the OS in wall-clock time. Leaving Tokio paused here can
        // auto-advance straight to reqwest's read deadline before that readiness
        // event arrives. Resume real time for the final body read. Any accidental
        // total deadline shorter than the 20-second jump is already expired and
        // is still observed when reqwest next polls the body.
        tokio::time::resume();

        assert_eq!(request.await.expect("request task").as_ref(), b"OK");
        server.await.expect("server task");
    }

    /// Serializes tests that mutate the process-wide `HTTP_PROXY`/`NO_PROXY`
    /// env so a leaked value cannot perturb the loopback-block tests above.
    static PROXY_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Issue #2570: the configured egress-proxy host is exempted from the
    /// SSRF DNS guard. With `HTTP_PROXY` pointing at a loopback listener (a
    /// hard-blocked address the guard would normally refuse), a request built
    /// by `base_client_builder()` for an EXTERNAL http URL must be routed to —
    /// and accepted by — that proxy listener. Before the fix the guard blocked
    /// the proxy host's own (loopback/private) address and the connect never
    /// happened (the 502/500 in #2570); the accepted connection is what proves
    /// the exemption is wired in.
    ///
    /// The proxy host MUST be a hostname (`localhost`), not an IP literal: an IP
    /// literal skips DNS resolution entirely, so the resolver — and therefore
    /// the exemption — would never be exercised. `localhost` resolves (via the
    /// SSRF resolver) to loopback, which is normally hard-blocked; the exempt
    /// entry (parsed from the proxy env) is what lets it through. The paired
    /// negative test [`test_unexempted_proxy_host_is_blocked_by_guard`] proves
    /// this listener would NOT be reached without the exemption.
    #[tokio::test]
    async fn test_configured_proxy_host_is_exempted_from_guard() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind proxy listener");
        let port = listener.local_addr().expect("local addr").port();

        // Both reqwest (proxy routing) and our SSRF resolver (the proxy-host
        // exempt-set) read the proxy env at builder-construction time. Set it,
        // build synchronously, then remove it immediately — this keeps the
        // process-wide env mutation to a synchronous window (no `.await` in
        // between) so it cannot perturb a concurrently-running test that also
        // builds a client. The `PROXY_ENV_LOCK` guard serializes that window
        // and is dropped before the request `.await` below, so it never
        // crosses an await point.
        let client = {
            let _proxy_env_guard = PROXY_ENV_LOCK.lock().unwrap();
            std::env::set_var("HTTP_PROXY", format!("http://localhost:{port}"));
            std::env::remove_var("NO_PROXY");
            std::env::remove_var("no_proxy");
            let client = base_client_builder()
                .timeout(Duration::from_secs(2))
                .build()
                .expect("build client");
            std::env::remove_var("HTTP_PROXY");
            client
        };

        // GET an external http host so the built-in proxy applies; we only care
        // that the connect reaches the proxy listener, not about a full response.
        let request = tokio::spawn(async move {
            let _ = client.get("http://example.com/").send().await;
        });

        let accepted = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await;

        request.abort();

        assert!(
            accepted.is_ok(),
            "the configured proxy host (localhost) must be exempted so the request \
             reaches the proxy listener at 127.0.0.1:{port}; got {accepted:?}"
        );
    }

    /// Discriminating negative for #2570: proves that (a) reqwest DOES route the
    /// proxy HOSTNAME through our custom SSRF DNS resolver, and (b) WITHOUT the
    /// exempt-set entry that resolver refuses the proxy's own loopback/private
    /// address — exactly the failure the exemption fixes. The proxy is set
    /// EXPLICITLY as a hostname (`localhost`, so DNS resolution — hence the
    /// resolver — is actually invoked) and paired with an EMPTY-exempt resolver.
    /// The request must be blocked before any TCP connection: the listener must
    /// never accept and `send()` must error. If reqwest bypassed the resolver
    /// for proxy hosts, the listener WOULD accept and this test would fail — so
    /// a pass confirms the resolver is on the proxy path and the exemption is
    /// load-bearing.
    #[tokio::test]
    async fn test_unexempted_proxy_host_is_blocked_by_guard() {
        use std::sync::Arc;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind proxy listener");
        let port = listener.local_addr().expect("local addr").port();

        // Explicit proxy at a loopback-resolving HOSTNAME + a resolver with an
        // EMPTY exempt-set (the pre-#2570 fail-closed behavior). No env mutation.
        let empty_exempt_resolver: Arc<dyn reqwest::dns::Resolve> =
            Arc::new(crate::services::ssrf_dns::SsrfGuardResolver::default());
        let client = reqwest::Client::builder()
            .proxy(reqwest::Proxy::all(format!("http://localhost:{port}")).expect("proxy url"))
            .dns_resolver(empty_exempt_resolver)
            .timeout(Duration::from_secs(2))
            .build()
            .expect("build client");

        let request =
            tokio::spawn(async move { client.get("http://example.com/").send().await.is_err() });

        let accepted = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
        let send_errored = request.await.expect("request task");

        assert!(
            accepted.is_err(),
            "an UNEXEMPTED loopback-resolving proxy host must be blocked by the \
             resolver; the listener must never accept, but it did: {accepted:?}"
        );
        assert!(
            send_errored,
            "the request through an unexempted loopback proxy must fail at the \
             resolver instead of connecting"
        );
    }

    // -------------------------------------------------------------------
    // #5459: a proxied destination gets the same address check as a direct one
    // -------------------------------------------------------------------

    use crate::api::validation::{BlockReason, OutboundUrlContext};
    use crate::services::env_proxy_guard::{EnvProxyGuard, Lookup};

    /// The six case variants of the proxy variables, each with the schemes
    /// `reqwest` routes through it.
    const PROXY_VAR_SCHEMES_5459: [(&str, &[&str]); 6] = [
        ("HTTP_PROXY", &["http"]),
        ("http_proxy", &["http"]),
        ("HTTPS_PROXY", &["https"]),
        ("https_proxy", &["https"]),
        ("ALL_PROXY", &["http", "https"]),
        ("all_proxy", &["http", "https"]),
    ];

    /// Every variable the environment proxy matcher and the upstream mode
    /// read, plus a mixed-case spelling the matcher must ignore.
    const ENV_PROXY_VARS_5459: [&str; 12] = [
        "HTTP_PROXY",
        "http_proxy",
        "HTTPS_PROXY",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "NO_PROXY",
        "no_proxy",
        "REQUEST_METHOD",
        "Http_Proxy",
        "AK_UPSTREAM_ENV_PROXY",
        "AK_ENV_PROXY_RESOLVES_DESTINATIONS",
    ];

    /// Run `build` with only `vars` set among [`ENV_PROXY_VARS_5459`], under
    /// [`PROXY_ENV_LOCK`], and restore the previous values. The matcher and
    /// the resolver's exempt set are read when a builder or guard is
    /// constructed, so `build` must construct it.
    fn with_env_proxy_5459<R>(vars: &[(&str, &str)], build: impl FnOnce() -> R) -> R {
        let _guard = PROXY_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let previous: Vec<(&str, Option<String>)> = ENV_PROXY_VARS_5459
            .iter()
            .map(|v| (*v, std::env::var(v).ok()))
            .collect();
        for v in ENV_PROXY_VARS_5459 {
            std::env::remove_var(v);
        }
        for (k, v) in vars {
            std::env::set_var(k, v);
        }
        let out = build();
        for (k, v) in previous {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        out
    }

    /// A pinned resolver: `rebound.example` answers loopback,
    /// `unresolvable.example` fails, `empty.example` answers nothing,
    /// `slow.example` never answers, every other name a public address.
    fn pinned_lookup_5459() -> Lookup {
        std::sync::Arc::new(|host: String| {
            Box::pin(async move {
                match host.as_str() {
                    "rebound.example" => Ok(vec!["127.0.0.1".parse().unwrap()]),
                    "unresolvable.example" => Err(std::io::Error::other("SERVFAIL")),
                    "empty.example" => Ok(vec![]),
                    "slow.example" => std::future::pending().await,
                    _ => Ok(vec!["93.184.216.34".parse().unwrap()]),
                }
            })
        })
    }

    /// A resolver that answers public until `rebound` is set, then loopback:
    /// a TTL-0 rebinding after the first fetch.
    fn flipping_lookup_5459(rebound: std::sync::Arc<std::sync::atomic::AtomicBool>) -> Lookup {
        std::sync::Arc::new(move |_host: String| {
            let rebound = rebound.load(std::sync::atomic::Ordering::SeqCst);
            Box::pin(async move {
                Ok(vec![if rebound {
                    "127.0.0.1"
                } else {
                    "93.184.216.34"
                }
                .parse()
                .unwrap()])
            })
        })
    }

    fn guard_5459(vars: &[(&str, &str)], lookup: Lookup) -> EnvProxyGuard {
        with_env_proxy_5459(vars, || {
            EnvProxyGuard::with_lookup(OutboundUrlContext::Upstream, lookup)
        })
    }

    fn url_5459(url: &str) -> reqwest::Url {
        reqwest::Url::parse(url).unwrap()
    }

    /// Every case variant proxies exactly the schemes `reqwest` proxies for
    /// it, and the proxy URL handed to `reqwest` keeps its credentials.
    #[test]
    fn test_every_proxy_variable_case_routes_like_reqwest_5459() {
        let proxy = "http://user:p%40ss@proxy.example:3128";
        for (var, schemes) in PROXY_VAR_SCHEMES_5459 {
            let guard = guard_5459(&[(var, proxy)], pinned_lookup_5459());
            for scheme in ["http", "https"] {
                assert_eq!(
                    guard.proxies(&url_5459(&format!("{scheme}://public.example/"))),
                    schemes.contains(&scheme),
                    "{var}: {scheme}"
                );
            }
            assert_eq!(
                guard.proxies_plain_http(),
                schemes.contains(&"http"),
                "{var}"
            );
            let matcher = with_env_proxy_5459(&[(var, proxy)], || {
                hyper_util::client::proxy::matcher::Matcher::from_system()
            });
            let dst: http::Uri = format!("{}://public.example/", schemes[0]).parse().unwrap();
            let url = crate::services::env_proxy_guard::intercept_proxy_url(
                &matcher.intercept(&dst).expect("intercepted"),
            );
            assert_eq!(
                (url.host_str(), url.port(), url.username(), url.password()),
                (Some("proxy.example"), Some(3128), "user", Some("p%40ss")),
                "{var}"
            );
        }
    }

    /// `NO_PROXY` (either case) sends a destination direct, where the SSRF
    /// resolver checks it; a mixed-case variable, an empty upper-case one in
    /// front of a lower-case one, and a CGI environment configure no proxy,
    /// exactly as for `reqwest`'s own environment proxy.
    #[test]
    fn test_env_proxy_routing_matches_reqwest_semantics_5459() {
        for no in ["NO_PROXY", "no_proxy"] {
            let guard = guard_5459(
                &[
                    ("HTTP_PROXY", "http://proxy.example:3128"),
                    (no, "rebound.example,10.0.0.0/8"),
                ],
                pinned_lookup_5459(),
            );
            assert!(!guard.proxies(&url_5459("http://rebound.example/")), "{no}");
            assert!(!guard.proxies(&url_5459("http://10.1.2.3/")), "{no}");
            assert!(guard.proxies(&url_5459("http://public.example/")), "{no}");
        }
        for vars in [
            &[("Http_Proxy", "http://proxy.example:3128")][..],
            &[
                ("HTTP_PROXY", ""),
                ("http_proxy", "http://proxy.example:3128"),
            ][..],
            &[
                ("HTTP_PROXY", "http://proxy.example:3128"),
                ("REQUEST_METHOD", "GET"),
            ][..],
        ] {
            let guard = guard_5459(vars, pinned_lookup_5459());
            assert!(
                !guard.proxies(&url_5459("http://rebound.example/")),
                "{vars:?}"
            );
            assert!(!guard.proxies_plain_http(), "{vars:?}");
        }
    }

    /// A `NO_PROXY` suffix that would also cover a probe host (`.invalid`)
    /// must not switch the checks off while real hosts are still proxied.
    #[test]
    fn test_no_proxy_suffix_does_not_disable_the_guard_5459() {
        for no in [".invalid", "invalid", "localhost,.local,.invalid"] {
            let guard = guard_5459(
                &[("HTTP_PROXY", "http://corp:3128"), ("NO_PROXY", no)],
                pinned_lookup_5459(),
            );
            assert!(guard.proxies(&url_5459("http://public.example/")), "{no}");
            assert!(!guard.proxies(&url_5459("http://x.invalid/")), "{no}");
            assert!(guard.proxies_plain_http(), "{no}");
        }
    }

    /// The destination check: names and literals the policy refuses, a name
    /// resolving to loopback, and a name that does not resolve (or resolves
    /// to nothing) are refused; a public name or literal passes.
    #[tokio::test]
    async fn test_proxied_destination_check_fails_closed_5459() {
        let guard = guard_5459(
            &[("HTTP_PROXY", "http://proxy.example:3128")],
            pinned_lookup_5459(),
        );
        for (host, refused) in [
            ("public.example", None),
            ("93.184.216.34", None),
            ("rebound.example", Some("ip")),
            ("127.0.0.1", Some("ip")),
            ("[::1]", Some("ip")),
            ("localhost", Some("hostname")),
            ("unresolvable.example", Some("unresolved")),
            ("empty.example", Some("unresolved")),
        ] {
            let got = guard.check(host).await.err();
            assert_eq!(
                got.as_ref().map(BlockReason::metric_label),
                refused,
                "{host}: {got:?}"
            );
        }
    }

    /// A lookup that answers a public address after `delay`.
    fn delayed_lookup_6578(delay: Duration) -> Lookup {
        std::sync::Arc::new(move |_host: String| {
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                Ok(vec!["93.184.216.34".parse().unwrap()])
            })
        })
    }

    /// A refused lookup says why: the budget ran out, the resolver's error,
    /// or an answer without an address (#6578).
    #[tokio::test(start_paused = true)]
    async fn test_unresolved_refusal_carries_its_cause_6578() {
        use crate::api::validation::UnresolvedCause;
        let guard = guard_5459(
            &[("HTTP_PROXY", "http://proxy.example:3128")],
            pinned_lookup_5459(),
        );
        for (host, cause) in [
            ("slow.example", UnresolvedCause::TimedOut),
            (
                "unresolvable.example",
                UnresolvedCause::ResolverError("SERVFAIL".into()),
            ),
            ("empty.example", UnresolvedCause::NoAddresses),
        ] {
            let got = guard.check(host).await.unwrap_err();
            assert_eq!(got.unresolved_cause(), Some(&cause), "{host}");
            assert_eq!(got.metric_label(), "unresolved", "{host}");
        }
    }

    /// Log output captured from a subscriber installed on this thread.
    #[derive(Clone, Default)]
    struct LogCapture6578(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl Write for LogCapture6578 {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// The refusal WARN of a proxied destination names the cause (#6578).
    #[tokio::test(start_paused = true)]
    async fn test_refusal_warn_names_the_cause_6578() {
        let guard = guard_5459(
            &[("HTTP_PROXY", "http://proxy.example:3128")],
            pinned_lookup_5459(),
        );
        let capture = LogCapture6578::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _default = tracing::subscriber::set_default(subscriber);
        let refused = guard.check_url(&url_5459("http://slow.example/pkg")).await;
        assert!(refused.is_err());
        let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(
            log.contains("refusing to send a disallowed destination"),
            "{log}"
        );
        assert!(log.contains("cause=lookup timed out"), "{log}");
        assert!(log.contains("reason=\"unresolved\""), "{log}");
    }

    /// Through the production upstream client: a lookup that outlasts the
    /// budget is refused as an SSRF refusal, inside the default connect
    /// timeout, and the WARN names the cause (#6578).
    #[tokio::test(start_paused = true)]
    async fn test_upstream_client_refuses_a_slow_lookup_with_its_cause_6578() {
        let client = with_env_proxy_5459(&[("HTTP_PROXY", "http://proxy.example:3128")], || {
            super::upstream_client_builder(Some(EnvProxyGuard::with_lookup(
                OutboundUrlContext::Upstream,
                pinned_lookup_5459(),
            )))
            .connect_timeout(Duration::from_secs(
                crate::config::ProxyUpstreamSettings::default().connect_secs,
            ))
            .build()
            .expect("build client")
        });
        let capture = LogCapture6578::default();
        let writer = capture.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let _default = tracing::subscriber::set_default(subscriber);
        assert_ssrf_refusal_5459(
            client.get("http://slow.example/simple/").send().await,
            "slow.example",
        );
        let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(log.contains("cause=lookup timed out"), "{log}");
        assert!(log.contains("destination=http://slow.example"), "{log}");
    }

    /// One lost DNS answer is not a refusal: glibc retries a query after
    /// 5 s (`RES_TIMEOUT`), and an answer to that retry still comes inside
    /// the budget. A lookup that outlasts the budget is refused (#6578).
    #[tokio::test(start_paused = true)]
    async fn test_lookup_budget_outlasts_one_resolver_retry_6578() {
        use crate::services::env_proxy_guard::LOOKUP_TIMEOUT;
        let vars = [("HTTP_PROXY", "http://proxy.example:3128")];
        let retried = guard_5459(&vars, delayed_lookup_6578(Duration::from_millis(5_500)));
        assert_eq!(retried.check("registry.example").await, Ok(()));
        let stuck = guard_5459(&vars, delayed_lookup_6578(LOOKUP_TIMEOUT * 2));
        assert_eq!(
            stuck
                .check("registry.example")
                .await
                .unwrap_err()
                .unresolved_cause(),
            Some(&crate::api::validation::UnresolvedCause::TimedOut)
        );
        // The check and the proxy connect share the connect timeout.
        assert!(
            LOOKUP_TIMEOUT
                < Duration::from_secs(crate::config::ProxyUpstreamSettings::default().connect_secs)
        );
        assert!(LOOKUP_TIMEOUT < Duration::from_secs(super::DEFAULT_PROXY_CONNECT_TIMEOUT_SECS));
    }

    /// A connect timeout at or below the lookup budget is reported at
    /// startup while the environment proxy is in use, and only then (#6578).
    #[test]
    fn test_connect_timeout_at_the_lookup_budget_warns_6578() {
        use crate::services::env_proxy_guard::{
            warn_if_connect_timeout_cuts_lookup as warns, LOOKUP_TIMEOUT,
        };
        let proxied = [("HTTPS_PROXY", "http://proxy.example:3128")];
        let var = "PROXY_UPSTREAM_CONNECT_TIMEOUT_SECS";
        assert!(with_env_proxy_5459(&proxied, || warns(var, LOOKUP_TIMEOUT)));
        assert!(!with_env_proxy_5459(&proxied, || warns(
            var,
            LOOKUP_TIMEOUT + Duration::from_secs(1)
        )));
        assert!(!with_env_proxy_5459(&[], || warns(var, LOOKUP_TIMEOUT)));
        let ignored = [
            ("HTTPS_PROXY", "http://proxy.example:3128"),
            ("AK_UPSTREAM_ENV_PROXY", "ignore"),
        ];
        assert!(!with_env_proxy_5459(&ignored, || warns(
            var,
            LOOKUP_TIMEOUT
        )));
    }

    /// A `Basic` value decodes back to the credentials it carries.
    #[test]
    fn test_decode_basic_auth_5459() {
        use crate::services::env_proxy_guard::decode_basic_auth;
        let value = reqwest::header::HeaderValue::from_static("Basic dXNlcjpwOnNz");
        assert_eq!(
            decode_basic_auth(&value),
            Some(("user".to_string(), "p:ss".to_string()))
        );
        for bad in ["Bearer dXNlcjpw", "Basic !!", "Basic dXNlcg=="] {
            let value = reqwest::header::HeaderValue::from_static(bad);
            assert_eq!(decode_basic_auth(&value), None, "{bad}");
        }
    }

    /// The connector request's `Debug` form names its destination; anything
    /// else reads as unreadable (and is refused by the layer).
    #[test]
    fn test_destination_from_connector_request_5459() {
        use crate::services::env_proxy_guard::destination_from_connector_request as parse;
        let uri = parse("Unnameable(http://public.example:8080/)").expect("parsed");
        assert_eq!(
            (uri.host(), uri.port_u16()),
            (Some("public.example"), Some(8080))
        );
        assert!(parse("Unnameable(https://[::1]:443/)").is_some());
        for bad in [
            "Other(http://a/)",
            "Unnameable(/relative)",
            "Unnameable(http://a/",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }

    /// `AK_UPSTREAM_ENV_PROXY`: `check` by default and for anything
    /// unrecognised, `ignore` in either case.
    #[test]
    fn test_upstream_env_proxy_mode_5459() {
        use crate::services::env_proxy_guard::{upstream_env_proxy_mode, UpstreamEnvProxyMode};
        for (value, mode) in [
            (None, UpstreamEnvProxyMode::Check),
            (Some("check"), UpstreamEnvProxyMode::Check),
            (Some(" IGNORE "), UpstreamEnvProxyMode::Ignore),
            (Some("off"), UpstreamEnvProxyMode::Check),
        ] {
            let vars: Vec<(&str, &str)> = value
                .map(|v| ("AK_UPSTREAM_ENV_PROXY", v))
                .into_iter()
                .collect();
            assert_eq!(
                with_env_proxy_5459(&vars, upstream_env_proxy_mode),
                mode,
                "{value:?}"
            );
        }
    }

    /// The startup warning fires when guarded clients inherit the proxy with
    /// private upstreams disallowed, and names both remedies.
    #[test]
    fn test_env_proxy_startup_warning_5459() {
        use crate::services::env_proxy_guard::UpstreamEnvProxyMode;
        let msg = super::warn_on_env_proxy_posture(UpstreamEnvProxyMode::Check, false, false)
            .expect("warning");
        assert!(msg.contains("destination policy"), "{msg}");
        assert!(msg.contains("AK_UPSTREAM_ENV_PROXY=ignore"), "{msg}");
        assert!(msg.contains("Each destination is resolved"), "{msg}");
        for resolves in [false, true] {
            assert_eq!(
                super::warn_on_env_proxy_posture(UpstreamEnvProxyMode::Check, true, resolves),
                None
            );
            assert_eq!(
                super::warn_on_env_proxy_posture(UpstreamEnvProxyMode::Ignore, false, resolves),
                None
            );
        }
    }

    /// A local stand-in for the operator's proxy. The URL is an IP literal,
    /// so no exempt-set entry is involved.
    async fn proxy_listener_5459() -> (tokio::net::TcpListener, String) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind proxy listener");
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        (listener, url)
    }

    /// The first line of the next request the proxy listener receives, or
    /// `None` when no connection arrives within `wait`. `respond` is written
    /// back before the connection closes.
    async fn next_proxy_request_5459(
        listener: &tokio::net::TcpListener,
        wait: Duration,
        respond: &[u8],
    ) -> Option<String> {
        let (mut sock, _) = tokio::time::timeout(wait, listener.accept())
            .await
            .ok()?
            .ok()?;
        let mut buf = vec![0u8; 4096];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        let _ = sock.write_all(respond).await;
        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
        Some(head.lines().next().unwrap_or_default().to_string())
    }

    /// `(connection number, request line)` of every request a test proxy saw.
    type SeenRequests5459 = std::sync::Arc<std::sync::Mutex<Vec<(usize, String)>>>;

    /// A keep-alive proxy: serves every request on every connection with a
    /// small 200, recording `(connection number, request line)`.
    fn keep_alive_proxy_5459(
        listener: tokio::net::TcpListener,
    ) -> (SeenRequests5459, tokio::task::JoinHandle<()>) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = std::sync::Arc::clone(&seen);
        let task = tokio::spawn(async move {
            let mut conn = 0;
            while let Ok((mut sock, _)) = listener.accept().await {
                conn += 1;
                let log = std::sync::Arc::clone(&log);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    loop {
                        let Ok(n) = sock.read(&mut buf).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                        let line = head.lines().next().unwrap_or_default().to_string();
                        log.lock().unwrap().push((conn, line));
                        if sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        (seen, task)
    }

    fn assert_ssrf_refusal_5459(result: reqwest::Result<reqwest::Response>, what: &str) {
        let err = result.expect_err(what);
        assert!(
            crate::services::ssrf_refusal::is_ssrf_refusal_error(&err),
            "{what}: expected an SSRF refusal, got {err:?}"
        );
    }

    fn build_5459(builder: reqwest::ClientBuilder) -> reqwest::Client {
        builder
            .timeout(Duration::from_secs(5))
            .build()
            .expect("build client")
    }

    /// The release-gate case: with each case variant of the proxy variables
    /// pointing at a live proxy, the production upstream client refuses a
    /// loopback destination (literal and host name) before anything reaches
    /// the proxy, for plain HTTP (absolute-form request) and HTTPS
    /// (`CONNECT`) alike. Before #5459 every one of these went to the proxy.
    #[tokio::test]
    async fn test_upstream_client_refuses_loopback_through_every_env_proxy_5459() {
        for (var, schemes) in PROXY_VAR_SCHEMES_5459 {
            let (listener, proxy_url) = proxy_listener_5459().await;
            let client = with_env_proxy_5459(&[(var, proxy_url.as_str())], || {
                build_5459(base_client_builder())
            });
            for scheme in schemes {
                for host in ["127.0.0.1", "localhost", "[::1]"] {
                    let dest = format!("{scheme}://{host}:9/simple/");
                    assert_ssrf_refusal_5459(
                        client.get(&dest).send().await,
                        &format!("{var}: {dest}"),
                    );
                    let reached =
                        next_proxy_request_5459(&listener, Duration::from_millis(200), b"").await;
                    assert_eq!(reached, None, "{var}: {dest} reached the proxy");
                }
            }
        }
    }

    /// The live form of the `.invalid` case: with `NO_PROXY` naming that
    /// suffix, a loopback destination is still refused before the proxy.
    #[tokio::test]
    async fn test_no_proxy_invalid_suffix_still_refuses_loopback_5459() {
        let (listener, proxy_url) = proxy_listener_5459().await;
        let client = with_env_proxy_5459(
            &[
                ("HTTP_PROXY", proxy_url.as_str()),
                ("NO_PROXY", "localhost,.local,.invalid"),
            ],
            || build_5459(base_client_builder()),
        );
        for dest in ["http://127.0.0.1:9/pkg", "http://[::1]:9/pkg"] {
            assert_ssrf_refusal_5459(client.get(dest).send().await, dest);
            let reached = next_proxy_request_5459(&listener, Duration::from_millis(200), b"").await;
            assert_eq!(reached, None, "{dest} reached the proxy");
        }
    }

    /// The production upstream builder with a pinned resolver behind its
    /// destination check: a host name resolving to loopback, and one that
    /// does not resolve, are refused before the proxy is contacted; a public
    /// one still goes through it, as an absolute-form `GET` for `http://` and
    /// as `CONNECT` for `https://` (the evidence split of #5459: only the
    /// former delivers a response body to this client).
    #[tokio::test]
    async fn test_proxied_hostname_resolving_to_loopback_is_refused_5459() {
        for (var, schemes) in PROXY_VAR_SCHEMES_5459 {
            let (listener, proxy_url) = proxy_listener_5459().await;
            let client = with_env_proxy_5459(&[(var, proxy_url.as_str())], || {
                build_5459(super::upstream_client_builder(Some(
                    EnvProxyGuard::with_lookup(OutboundUrlContext::Upstream, pinned_lookup_5459()),
                )))
            });
            for scheme in schemes {
                for host in ["rebound.example", "unresolvable.example"] {
                    assert_ssrf_refusal_5459(
                        client
                            .get(format!("{scheme}://{host}/simple/"))
                            .send()
                            .await,
                        &format!("{var}: {scheme}://{host}"),
                    );
                    let reached =
                        next_proxy_request_5459(&listener, Duration::from_millis(200), b"").await;
                    assert_eq!(reached, None, "{var}: {scheme}://{host} reached the proxy");
                }

                let request = {
                    let client = client.clone();
                    let url = format!("{scheme}://public.example/simple/");
                    tokio::spawn(async move { client.get(url).send().await.is_ok() })
                };
                let line = next_proxy_request_5459(
                    &listener,
                    Duration::from_secs(5),
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await
                .unwrap_or_else(|| panic!("{var}: {scheme}: public host never reached the proxy"));
                let expected = match *scheme {
                    "http" => "GET http://public.example/simple/ HTTP/1.1",
                    _ => "CONNECT public.example:443 HTTP/1.1",
                };
                assert_eq!(line, expected, "{var}: {scheme}");
                let _ = tokio::time::timeout(Duration::from_secs(5), request).await;
            }
        }
    }

    /// Installs a guard for the upstream send path's per-request check and
    /// removes it again when dropped, so the test need not keep the proxy
    /// variables set (outside [`PROXY_ENV_LOCK`]) while it sends.
    struct UpstreamGuardOverride5459;

    impl UpstreamGuardOverride5459 {
        fn install(guard: EnvProxyGuard) -> Self {
            *crate::services::env_proxy_guard::TEST_UPSTREAM_GUARD
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(guard);
            Self
        }
    }

    impl Drop for UpstreamGuardOverride5459 {
        fn drop(&mut self) {
            *crate::services::env_proxy_guard::TEST_UPSTREAM_GUARD
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        }
    }

    /// The keep-alive bypass: the first plain-HTTP fetch of a host goes
    /// through the proxy on a pooled connection, then its DNS answer turns
    /// to loopback. The upstream send path refuses the next request before
    /// it goes out; a request sent around that path rides the pooled
    /// connection unchecked, which is why the per-request check is needed.
    #[tokio::test]
    async fn test_reused_proxy_connection_is_rechecked_per_request_5459() {
        let rebound = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (listener, proxy_url) = proxy_listener_5459().await;
        let guard = guard_5459(
            &[("HTTP_PROXY", proxy_url.as_str())],
            flipping_lookup_5459(std::sync::Arc::clone(&rebound)),
        );
        let _override = UpstreamGuardOverride5459::install(guard.clone());
        let client = with_env_proxy_5459(&[("HTTP_PROXY", proxy_url.as_str())], || {
            build_5459(super::upstream_client_builder(Some(guard)))
        });
        let (seen, proxy) = keep_alive_proxy_5459(listener);
        let send = |path: &str| {
            crate::services::upstream_tracing::send_upstream(
                client.get(format!("http://flip.example/{path}")),
            )
        };

        let first = send("first").await.expect("first fetch through the proxy");
        assert_eq!(first.text().await.unwrap(), "ok");

        rebound.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_ssrf_refusal_5459(send("second").await, "rebound host on the send path");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![(1, "GET http://flip.example/first HTTP/1.1".to_string())],
            "the refused request must not reach the proxy"
        );

        // Control: around the send path the pooled connection carries it.
        let around = client.get("http://flip.example/around").send().await;
        assert!(around.is_ok(), "{around:?}");
        assert_eq!(
            seen.lock().unwrap().last().cloned(),
            Some((1, "GET http://flip.example/around HTTP/1.1".to_string())),
            "the control must ride the same pooled connection"
        );
        proxy.abort();
    }

    /// The per-request recheck judges only a client that follows the
    /// environment proxy: a per-repository `direct`/`explicit` client's
    /// request (`env_proxy: false`) goes out even for a host the backend
    /// cannot resolve, while the same request from the shared client is
    /// refused.
    #[tokio::test]
    async fn test_recheck_skips_clients_off_the_env_proxy_5459() {
        let _override = UpstreamGuardOverride5459::install(guard_5459(
            &[("HTTP_PROXY", "http://proxy.example:3128")],
            pinned_lookup_5459(),
        ));
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&server)
            .await;
        // The per-repository client's own routing reaches the upstream.
        let client = loopback_client_from(
            reqwest::Client::builder().resolve("unresolvable.example", *server.address()),
        );
        let url = format!(
            "http://unresolvable.example:{}/pkg",
            server.address().port()
        );
        let send = |env_proxy| {
            crate::services::upstream_tracing::send_upstream_for(client.get(&url), env_proxy)
        };
        let direct = send(false)
            .await
            .expect("an explicit/direct client is not rechecked");
        assert_eq!(direct.status(), reqwest::StatusCode::OK);
        assert_ssrf_refusal_5459(send(true).await, "the shared client is rechecked");
    }

    /// The webhook and SSO clients, which do not use the upstream send path,
    /// keep no idle plain-HTTP proxy connection: each request opens (and is
    /// checked on) its own connection.
    #[tokio::test]
    async fn test_webhook_and_sso_clients_do_not_reuse_plain_http_proxy_connections_5459() {
        for (name, builder) in [
            (
                "webhook",
                webhook_client_builder as fn() -> reqwest::ClientBuilder,
            ),
            ("sso", sso_client_builder),
        ] {
            let (listener, proxy_url) = proxy_listener_5459().await;
            let client = with_env_proxy_5459(&[("HTTP_PROXY", proxy_url.as_str())], || {
                build_5459(builder())
            });
            let (seen, proxy) = keep_alive_proxy_5459(listener);
            for _ in 0..2 {
                let resp = client.get("http://93.184.216.34/hook").send().await;
                assert!(resp.is_ok(), "{name}: {resp:?}");
                let _ = resp.unwrap().bytes().await;
            }
            let conns: Vec<usize> = seen.lock().unwrap().iter().map(|(c, _)| *c).collect();
            assert_eq!(conns, vec![1, 2], "{name}");
            proxy.abort();
        }
    }

    /// A redirect answered through the environment proxy is checked like a
    /// direct one, and a hop the proxy would carry is refused when its host
    /// does not resolve here; neither hop is sent to the proxy.
    #[tokio::test]
    async fn test_proxied_redirect_to_loopback_or_unresolvable_is_refused_5459() {
        for location in [
            "http://127.0.0.1:9/latest/meta-data/",
            "http://ak-redirect-target.invalid/",
        ] {
            let (listener, proxy_url) = proxy_listener_5459().await;
            let client = with_env_proxy_5459(&[("HTTP_PROXY", proxy_url.as_str())], || {
                build_5459(base_client_builder())
            });
            let request =
                tokio::spawn(async move { client.get("http://93.184.216.34/pkg").send().await });
            let respond = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            );
            let line =
                next_proxy_request_5459(&listener, Duration::from_secs(5), respond.as_bytes())
                    .await
                    .expect("the public destination reaches the proxy");
            assert_eq!(line, "GET http://93.184.216.34/pkg HTTP/1.1");
            let result = tokio::time::timeout(Duration::from_secs(10), request)
                .await
                .expect("request finishes")
                .expect("request task");
            assert_ssrf_refusal_5459(result, location);
            let reached = next_proxy_request_5459(&listener, Duration::from_millis(200), b"").await;
            assert_eq!(
                reached, None,
                "{location}: the refused hop reached the proxy"
            );
        }
    }

    /// `NO_PROXY`, a mixed-case variable and `AK_UPSTREAM_ENV_PROXY=ignore`
    /// leave a destination direct, where the SSRF resolver refuses a
    /// loopback host name; the proxy is never contacted.
    #[tokio::test]
    async fn test_direct_destinations_under_an_env_proxy_stay_guarded_5459() {
        for vars in [
            &[("HTTP_PROXY", "PROXY"), ("NO_PROXY", "localhost")][..],
            &[("http_proxy", "PROXY"), ("no_proxy", "localhost")][..],
            &[("Http_Proxy", "PROXY")][..],
            &[("HTTP_PROXY", "PROXY"), ("AK_UPSTREAM_ENV_PROXY", "ignore")][..],
        ] {
            let (listener, proxy_url) = proxy_listener_5459().await;
            let vars: Vec<(&str, &str)> = vars
                .iter()
                .map(|(k, v)| {
                    (
                        *k,
                        if *v == "PROXY" {
                            proxy_url.as_str()
                        } else {
                            *v
                        },
                    )
                })
                .collect();
            let client = with_env_proxy_5459(&vars, || build_5459(base_client_builder()));
            assert_ssrf_refusal_5459(
                client.get("http://localhost:9/").send().await,
                &format!("{vars:?}"),
            );
            let reached = next_proxy_request_5459(&listener, Duration::from_millis(200), b"").await;
            assert_eq!(reached, None, "{vars:?}: reached the proxy");
        }
    }

    /// With `AK_UPSTREAM_ENV_PROXY=ignore` an allowed destination also goes
    /// direct, not to the proxy.
    #[tokio::test]
    async fn test_ignore_mode_never_uses_the_env_proxy_5459() {
        let (listener, proxy_url) = proxy_listener_5459().await;
        let client = with_env_proxy_5459(
            &[
                ("HTTP_PROXY", proxy_url.as_str()),
                ("AK_UPSTREAM_ENV_PROXY", "ignore"),
            ],
            || {
                base_client_builder()
                    .timeout(Duration::from_millis(500))
                    .build()
                    .unwrap()
            },
        );
        // TEST-NET-1: unroutable, so the direct attempt just times out.
        let _ = client.get("http://192.0.2.1/pkg").send().await;
        let reached = next_proxy_request_5459(&listener, Duration::from_millis(200), b"").await;
        assert_eq!(reached, None, "ignore mode reached the proxy");
    }

    // -------------------------------------------------------------------
    // #6747, #7226: a proxy that resolves destinations itself
    // -------------------------------------------------------------------

    const RESOLVES_7226: (&str, &str) = ("AK_ENV_PROXY_RESOLVES_DESTINATIONS", "true");

    /// A host with no external DNS: `rebound.example` answers loopback,
    /// `mirror.example` a private address (an internal zone the host does
    /// resolve), `slow.example` never answers, every other name fails.
    fn no_external_dns_7226() -> Lookup {
        std::sync::Arc::new(|host: String| {
            Box::pin(async move {
                match host.as_str() {
                    "rebound.example" => Ok(vec!["127.0.0.1".parse().unwrap()]),
                    "mirror.example" => Ok(vec!["10.0.0.7".parse().unwrap()]),
                    "slow.example" => std::future::pending().await,
                    _ => Err(std::io::Error::other("SERVFAIL")),
                }
            })
        })
    }

    /// The 502 a test proxy answers with.
    const PROXY_502_7226: &[u8] =
        b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    /// With the mode on, every guarded client hands a name the resolver here
    /// answers without an address to the proxy: an absolute-form `GET` for
    /// `http://`, a `CONNECT` for `https://`. Refused before the proxy on
    /// main.
    #[tokio::test]
    async fn test_resolving_proxy_carries_names_that_do_not_resolve_here_7226() {
        for (name, builder) in [
            (
                "upstream",
                base_client_builder as fn() -> reqwest::ClientBuilder,
            ),
            ("webhook", webhook_client_builder),
            ("sso", sso_client_builder),
            ("internal", internal_service_client_builder),
        ] {
            for (var, scheme) in [("HTTP_PROXY", "http"), ("HTTPS_PROXY", "https")] {
                let (listener, proxy_url) = proxy_listener_5459().await;
                let client =
                    with_env_proxy_5459(&[(var, proxy_url.as_str()), RESOLVES_7226], || {
                        crate::services::env_proxy_guard::TEST_LOOKUP
                            .with(|l| *l.borrow_mut() = Some(no_external_dns_7226()));
                        let client = build_5459(builder());
                        crate::services::env_proxy_guard::TEST_LOOKUP
                            .with(|l| *l.borrow_mut() = None);
                        client
                    });
                let request = tokio::spawn(async move {
                    client
                        .get(format!("{scheme}://repo1.maven.org/maven2/"))
                        .send()
                        .await
                });
                let line =
                    next_proxy_request_5459(&listener, Duration::from_secs(10), PROXY_502_7226)
                        .await
                        .unwrap_or_else(|| panic!("{name}: {scheme}: never reached the proxy"));
                let expected = match scheme {
                    "http" => "GET http://repo1.maven.org/maven2/ HTTP/1.1",
                    _ => "CONNECT repo1.maven.org:443 HTTP/1.1",
                };
                assert_eq!(line, expected, "{name}");
                let _ = tokio::time::timeout(Duration::from_secs(5), request).await;
            }
        }
    }

    /// The upstream send path's per-request check leaves such a name to the
    /// proxy too, also on a reused plain-HTTP proxy connection.
    #[tokio::test]
    async fn test_upstream_send_path_leaves_unresolved_names_to_the_proxy_7226() {
        let (listener, proxy_url) = proxy_listener_5459().await;
        let vars = [("HTTP_PROXY", proxy_url.as_str()), RESOLVES_7226];
        let guard = guard_5459(&vars, no_external_dns_7226());
        let _override = UpstreamGuardOverride5459::install(guard.clone());
        let client = with_env_proxy_5459(&vars, || {
            build_5459(super::upstream_client_builder(Some(guard)))
        });
        let (seen, proxy) = keep_alive_proxy_5459(listener);
        for path in ["first", "second"] {
            let resp = crate::services::upstream_tracing::send_upstream(
                client.get(format!("http://repo1.maven.example/{path}")),
            )
            .await
            .unwrap_or_else(|e| panic!("{path}: {e:?}"));
            assert_eq!(resp.text().await.unwrap(), "ok", "{path}");
        }
        assert_eq!(
            seen.lock().unwrap().clone(),
            vec![
                (
                    1,
                    "GET http://repo1.maven.example/first HTTP/1.1".to_string()
                ),
                (
                    1,
                    "GET http://repo1.maven.example/second HTTP/1.1".to_string()
                ),
            ]
        );
        proxy.abort();
    }

    /// With the mode on, only a name the resolver here answers without an
    /// address is left to the proxy. Literals, the blocked names, a name
    /// resolving to a refused address, a lookup that times out, a
    /// single-label name, a private suffix and an IP-like last label are
    /// refused as before. With the mode off, or set to anything but `true`/`1`, a name
    /// that does not resolve is refused.
    #[tokio::test(start_paused = true)]
    async fn test_resolving_proxy_keeps_every_check_that_needs_no_dns_7226() {
        let proxy = ("HTTP_PROXY", "http://proxy.example:3128");
        let on = guard_5459(&[proxy, RESOLVES_7226], no_external_dns_7226());
        for (host, refused) in [
            ("repo1.maven.org", None),
            ("Repo1.Maven.Org.", None),
            ("slow.example", Some("unresolved")),
            ("rebound.example", Some("ip")),
            ("mirror.example", Some("ip")),
            ("127.0.0.1", Some("ip")),
            ("10.0.0.1", Some("ip")),
            ("169.254.169.254", Some("ip")),
            ("100.100.100.200", Some("ip")),
            ("[::1]", Some("ip")),
            ("[::ffff:127.0.0.1]", Some("ip")),
            ("[::ffff:169.254.169.254]", Some("ip")),
            ("[::127.0.0.1]", Some("ip")),
            ("[fd00::1]", Some("ip")),
            ("[fe80::1]", Some("ip")),
            ("localhost", Some("hostname")),
            ("api.localhost", Some("hostname")),
            ("metadata.google.internal", Some("hostname")),
            ("postgres", Some("hostname")),
            ("intranet", Some("unresolved")),
            ("intranet.", Some("unresolved")),
            ("nexus.internal", Some("unresolved")),
            ("printer.local", Some("unresolved")),
            ("nas.home.arpa", Some("unresolved")),
            ("box.localdomain", Some("unresolved")),
            ("NEXUS.INTERNAL.", Some("unresolved")),
            ("kubernetes.default.svc", Some("unresolved")),
            ("vault.service.consul", Some("unresolved")),
            ("git.corp", Some("unresolved")),
            ("x.home", Some("unresolved")),
            ("x.intranet", Some("unresolved")),
            ("x.private", Some("unresolved")),
            ("nas.lan", Some("unresolved")),
            ("ci.test", Some("unresolved")),
            ("0x7f.1", Some("unresolved")),
            ("10.0.0.1.2", Some("unresolved")),
        ] {
            let got = on.check(host).await.err();
            assert_eq!(
                got.as_ref().map(BlockReason::metric_label),
                refused,
                "{host}: {got:?}"
            );
        }
        for vars in [
            &[proxy][..],
            &[proxy, ("AK_ENV_PROXY_RESOLVES_DESTINATIONS", "false")][..],
            &[proxy, ("AK_ENV_PROXY_RESOLVES_DESTINATIONS", "yes")][..],
        ] {
            let off = guard_5459(vars, no_external_dns_7226());
            let got = off.check("repo1.maven.org").await.err();
            assert_eq!(
                got.as_ref().map(BlockReason::metric_label),
                Some("unresolved"),
                "{vars:?}"
            );
        }
    }

    /// Through the production client with the mode on: literal loopback and
    /// metadata destinations and `localhost` are refused before the proxy.
    #[tokio::test]
    async fn test_resolving_proxy_still_refuses_literals_before_the_proxy_7226() {
        let (listener, proxy_url) = proxy_listener_5459().await;
        let client = with_env_proxy_5459(
            &[
                ("HTTP_PROXY", proxy_url.as_str()),
                ("HTTPS_PROXY", proxy_url.as_str()),
                RESOLVES_7226,
            ],
            || build_5459(base_client_builder()),
        );
        for dest in [
            "http://127.0.0.1:9/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "https://[::1]:9/",
            "http://localhost:9/",
            "https://metadata.google.internal/",
            "http://[::127.0.0.1]:9/",
        ] {
            assert_ssrf_refusal_5459(client.get(dest).send().await, dest);
            let reached = next_proxy_request_5459(&listener, Duration::from_millis(200), b"").await;
            assert_eq!(reached, None, "{dest} reached the proxy");
        }
    }

    /// With the mode on, a `NO_PROXY` destination still connects directly:
    /// `localhost` is refused by the connect-time resolver and a name that
    /// does not resolve fails, neither reaches the proxy.
    #[tokio::test]
    async fn test_resolving_proxy_leaves_no_proxy_destinations_direct_7226() {
        let (listener, proxy_url) = proxy_listener_5459().await;
        let client = with_env_proxy_5459(
            &[
                ("HTTP_PROXY", proxy_url.as_str()),
                ("NO_PROXY", "localhost,.ak-7226.invalid"),
                RESOLVES_7226,
            ],
            || build_5459(base_client_builder()),
        );
        assert_ssrf_refusal_5459(client.get("http://localhost:9/").send().await, "localhost");
        let reached = next_proxy_request_5459(&listener, Duration::from_millis(200), b"").await;
        assert_eq!(reached, None, "localhost reached the proxy");
        let direct = client.get("http://repo1.ak-7226.invalid/").send().await;
        assert!(direct.is_err(), "{direct:?}");
        let reached = next_proxy_request_5459(&listener, Duration::from_millis(200), b"").await;
        assert_eq!(reached, None, "a NO_PROXY name reached the proxy");
    }

    /// With the mode on, a redirect hop the proxy would carry follows to a
    /// name that does not resolve here, and a hop to loopback is still
    /// refused before the proxy.
    #[tokio::test]
    async fn test_resolving_proxy_redirect_hops_7226() {
        for (location, followed) in [
            ("http://cdn.ak-7226.invalid/blob", true),
            ("http://127.0.0.1:9/latest/meta-data/", false),
            ("http://registry.svc/", false),
        ] {
            let (listener, proxy_url) = proxy_listener_5459().await;
            let client =
                with_env_proxy_5459(&[("HTTP_PROXY", proxy_url.as_str()), RESOLVES_7226], || {
                    // The system resolver looks the hop up twice (`.invalid`
                    // never resolves), so allow more than one lookup budget.
                    base_client_builder()
                        .timeout(Duration::from_secs(15))
                        .build()
                        .expect("build client")
                });
            let request =
                tokio::spawn(async move { client.get("http://93.184.216.34/pkg").send().await });
            let respond = format!(
                "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            );
            let line =
                next_proxy_request_5459(&listener, Duration::from_secs(5), respond.as_bytes())
                    .await
                    .expect("the public destination reaches the proxy");
            assert_eq!(line, "GET http://93.184.216.34/pkg HTTP/1.1");
            if followed {
                let hop =
                    next_proxy_request_5459(&listener, Duration::from_secs(10), PROXY_502_7226)
                        .await;
                assert_eq!(hop, Some(format!("GET {location} HTTP/1.1")), "{location}");
                let _ = tokio::time::timeout(Duration::from_secs(5), request).await;
                continue;
            }
            let result = tokio::time::timeout(Duration::from_secs(10), request)
                .await
                .expect("request finishes")
                .expect("request task");
            assert_ssrf_refusal_5459(result, location);
            let hop = next_proxy_request_5459(&listener, Duration::from_millis(200), b"").await;
            assert_eq!(hop, None, "{location}: the refused hop reached the proxy");
        }
    }

    /// `AK_ENV_PROXY_RESOLVES_DESTINATIONS`: on for `true` or `1` in any
    /// case, off when unset and for anything else.
    #[test]
    fn test_env_proxy_resolves_destinations_parsing_7226() {
        use crate::services::env_proxy_guard::env_proxy_resolves_destinations;
        for (value, on) in [
            (None, false),
            (Some(""), false),
            (Some("false"), false),
            (Some("0"), false),
            (Some("yes"), false),
            (Some("on"), false),
            (Some("true"), true),
            (Some(" TRUE "), true),
            (Some("1"), true),
        ] {
            let vars: Vec<(&str, &str)> = value
                .map(|v| ("AK_ENV_PROXY_RESOLVES_DESTINATIONS", v))
                .into_iter()
                .collect();
            assert_eq!(
                with_env_proxy_5459(&vars, env_proxy_resolves_destinations),
                on,
                "{value:?}"
            );
        }
    }

    /// The startup note names the proxy's duty when the mode is on, and says
    /// it does nothing without a proxy.
    #[test]
    fn test_resolving_proxy_startup_warning_7226() {
        let msg = super::warn_on_delegated_resolution(true, true).expect("warning");
        assert!(msg.contains("destination policy"), "{msg}");
        let msg = super::warn_on_delegated_resolution(true, false).expect("warning");
        assert!(msg.contains("no effect"), "{msg}");
        assert_eq!(super::warn_on_delegated_resolution(false, true), None);
        assert_eq!(super::warn_on_delegated_resolution(false, false), None);
    }

    /// With delegation on, the posture warning no longer says every
    /// destination is resolved here, only those that resolve
    #[test]
    fn test_env_proxy_posture_warning_with_delegation_7226() {
        use crate::services::env_proxy_guard::UpstreamEnvProxyMode;
        let msg = super::warn_on_env_proxy_posture(UpstreamEnvProxyMode::Check, false, true)
            .expect("warning");
        assert!(msg.contains("destination that resolves here"), "{msg}");
        assert!(!msg.contains("Each destination is resolved"), "{msg}");
        assert!(msg.contains("destination policy"), "{msg}");
    }

    /// Proxy variables set to the empty string, as docker-compose.yml sets
    /// them by default, are no proxy, so the startup log takes the "no
    /// effect" branch
    #[test]
    fn test_empty_proxy_vars_are_not_a_configured_proxy_7226() {
        use crate::services::env_proxy_guard::env_proxy_configured;
        let empty = [("HTTP_PROXY", ""), ("HTTPS_PROXY", " "), ("ALL_PROXY", "")];
        assert!(!with_env_proxy_5459(&empty, env_proxy_configured));
        assert!(!with_env_proxy_5459(&[], env_proxy_configured));
        for var in ["HTTP_PROXY", "https_proxy", "ALL_PROXY"] {
            assert!(
                with_env_proxy_5459(&[(var, "http://proxy.example:3128")], env_proxy_configured),
                "{var}"
            );
        }
    }

    /// A delegated destination is counted by surface, a refused one is not
    #[test]
    fn test_delegated_destinations_are_counted_7226() {
        use crate::services::metrics_service::capture_counters_async;
        let proxy = ("HTTP_PROXY", "http://proxy.example:3128");
        let on = guard_5459(&[proxy, RESOLVES_7226], no_external_dns_7226());
        let ((), counted) = capture_counters_async(|| async {
            assert!(on.check("repo1.maven.org").await.is_ok());
            assert!(on.check("nexus.internal").await.is_err());
        });
        assert_eq!(
            counted.get("ak_env_proxy_delegated_total", &[("surface", "upstream")]),
            1
        );
        assert_eq!(counted.get("ak_env_proxy_delegated_total", &[]), 1);
    }

    // -------------------------------------------------------------------
    // read_json_capped (#2834): OIDC outbound response-size cap
    // -------------------------------------------------------------------

    use super::read_json_capped;

    /// A small, well-formed JSON body under the cap deserializes normally.
    #[tokio::test]
    async fn test_read_json_capped_small_body_ok() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"issuer": "https://idp.example.com"})),
            )
            .mount(&server)
            .await;

        let resp = loopback_test_client()
            .get(server.uri())
            .send()
            .await
            .unwrap();
        let value: serde_json::Value = read_json_capped(resp, 1024).await.unwrap();
        assert_eq!(value["issuer"], "https://idp.example.com");
    }

    /// A valid JSON body exactly at the cap is still accepted (the limit is
    /// inclusive; only EXCEEDING it errors).
    #[tokio::test]
    async fn test_read_json_capped_body_exactly_at_cap_ok() {
        // 64-byte JSON document, read with a 64-byte cap.
        let body = format!("{{\"pad\":\"{}\"}}", "x".repeat(64 - 10));
        assert_eq!(body.len(), 64);

        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200).set_body_raw(body, "application/json"),
            )
            .mount(&server)
            .await;

        let resp = loopback_test_client()
            .get(server.uri())
            .send()
            .await
            .unwrap();
        let value: serde_json::Value = read_json_capped(resp, 64).await.unwrap();
        assert!(value["pad"].is_string());
    }

    /// A chunked body (no Content-Length, so the header short-circuit cannot
    /// fire) that grows past the cap must be aborted mid-stream with a clear
    /// error, not buffered to completion.
    #[tokio::test]
    async fn test_read_json_capped_streamed_body_over_cap_errors() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let payload = vec![b'a'; 256];
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Type: application/json\r\n\
                          Transfer-Encoding: chunked\r\n\
                          Connection: close\r\n\r\n",
                    )
                    .await;
                let _ = sock.write_all(b"100\r\n").await;
                let _ = sock.write_all(&payload).await;
                let _ = sock.write_all(b"\r\n0\r\n\r\n").await;
            }
        });

        let resp = loopback_test_client()
            .get(format!("http://127.0.0.1:{}/", addr.port()))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.content_length(),
            None,
            "chunked response must not carry a Content-Length, or this test \
             would exercise the header short-circuit instead of the stream cap"
        );
        let err = read_json_capped::<serde_json::Value>(resp, 64)
            .await
            .expect_err("a 256-byte chunked body must exceed the 64-byte cap");
        join_loopback_server(server).await;
        assert!(
            err.contains("exceeds the 64-byte limit"),
            "expected size-cap error, got: {err}"
        );
    }

    /// A Content-Length header above the cap must be refused WITHOUT reading
    /// the body: the server here never sends a single body byte and holds the
    /// socket open, so anything that tried to read would hang until the outer
    /// timeout instead of returning immediately.
    #[tokio::test]
    async fn test_read_json_capped_content_length_over_cap_errors_without_reading_body() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Type: application/json\r\n\
                          Content-Length: 10485760\r\n\r\n",
                    )
                    .await;
                // Hold the connection open, never sending the body.
                tokio::time::sleep(Duration::from_secs(30)).await;
            }
        });

        let resp = loopback_test_client()
            .get(format!("http://127.0.0.1:{}/", addr.port()))
            .send()
            .await
            .unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            read_json_capped::<serde_json::Value>(resp, 512 * 1024),
        )
        .await
        .expect("oversized Content-Length must be refused immediately, not by reading the body");
        server.abort();

        let err = result.expect_err("10 MiB declared body must exceed the 512 KiB cap");
        assert!(
            err.contains("10485760") && err.contains("exceeds"),
            "expected declared-length cap error, got: {err}"
        );
    }

    /// A body under the cap that is not valid JSON surfaces a parse error
    /// (the cap must not mask deserialization failures).
    #[tokio::test]
    async fn test_read_json_capped_invalid_json_errors() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_raw("not json at all", "application/json"),
            )
            .mount(&server)
            .await;

        let resp = loopback_test_client()
            .get(server.uri())
            .send()
            .await
            .unwrap();
        let err = read_json_capped::<serde_json::Value>(resp, 1024)
            .await
            .expect_err("non-JSON body must fail deserialization");
        assert!(
            err.contains("invalid JSON"),
            "expected JSON parse error, got: {err}"
        );
    }
    // -------------------------------------------------------------------
    // #3377: process-wide proxy env must not capture this module's tests
    // -------------------------------------------------------------------

    /// Regression test for #3377: a client built for this module's own
    /// loopback listeners must not be routed through a proxy.
    ///
    /// The proxy is supplied EXPLICITLY rather than through `HTTP_PROXY`,
    /// deliberately. `std::env::set_var` is process-wide, so under `cargo
    /// test`'s single-process runner a test that sets it can capture any client
    /// another test builds at that moment — which is the bug being fixed here,
    /// and reproducing it that way would inflict it on unrelated tests
    /// elsewhere in the binary. reqwest keeps environment proxies in the same
    /// proxy list an explicit `Proxy::all` goes into, and `no_proxy()` clears
    /// that list and disables the environment lookup, so an explicit proxy
    /// exercises exactly the step `loopback_test_client()` depends on, with no
    /// process-wide side effect.
    ///
    /// The proxy is a socket that is bound but never `accept()`ed: the TCP
    /// handshake still completes from the kernel backlog, so a captured client
    /// CONNECTS and then waits forever — the shape of the reported hang rather
    /// than a fast connection-refused.
    #[tokio::test]
    async fn test_loopback_client_is_not_captured_by_a_proxy_3377() {
        use tokio::net::TcpListener;

        let blackhole = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blackhole_url = format!(
            "http://127.0.0.1:{}",
            blackhole.local_addr().unwrap().port()
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = format!(
            "http://127.0.0.1:{}/",
            listener.local_addr().unwrap().port()
        );
        let server = tokio::spawn(async move {
            // Two requests: the negative control's (if it ever arrives) and the
            // proxy-immune client's.
            for _ in 0..2 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\n\
                          Content-Type: application/json\r\n\
                          Content-Length: 14\r\n\
                          Connection: close\r\n\r\n\
                          {\"issuer\":\"x\"}",
                    )
                    .await;
            }
        });

        let proxied_builder = || {
            reqwest::Client::builder()
                .proxy(reqwest::Proxy::all(&blackhole_url).expect("proxy url"))
        };

        // Negative control: without the helper the proxy DOES capture the
        // request, so the black hole is real and the positive case below is not
        // passing vacuously.
        let captured = proxied_builder().build().expect("build captured client");
        let control =
            tokio::time::timeout(Duration::from_secs(3), captured.get(&target).send()).await;
        assert!(
            control.is_err(),
            "the black-hole proxy must swallow a client that honours it, or this \
             test proves nothing; got {control:?}"
        );

        // The helper must reach the listener directly regardless.
        let client = loopback_client_from(proxied_builder());
        let resp = tokio::time::timeout(Duration::from_secs(10), client.get(&target).send())
            .await
            .expect(
                "a client built through `loopback_client_from` must go DIRECT to the \
                 test's own listener instead of waiting on the proxy (#3377)",
            )
            .expect("the direct loopback request must succeed");

        let value: serde_json::Value = read_json_capped(resp, 1024)
            .await
            .expect("the listener's small JSON body must parse");
        assert_eq!(value["issuer"], "x");

        server.abort();
        drop(blackhole);
    }

    /// Source guard for #3377: keeps the two failure modes from creeping back
    /// into a test added later, when the flake they cause would again be
    /// blamed on whatever branch happened to surface it.
    ///
    /// The needles are assembled at runtime — a contiguous literal would match
    /// this test's own source and make the guard fail vacuously.
    #[test]
    fn test_module_avoids_env_proxy_sensitive_clients_and_unbounded_joins_3377() {
        let src = include_str!("http_client.rs");
        let tests_start = src
            .find("\nmod tests {")
            .expect("the tests module must exist");
        let window = &src[tests_start..];

        let bare_client = format!("{}{}", "reqwest::Client::", "new()");
        assert!(
            !window.contains(&bare_client),
            "a test in this module builds its HTTP client with the bare constructor, \
             which inherits the process-wide proxy env and can be captured by a \
             concurrent test that sets HTTP_PROXY. Use `loopback_test_client()` (#3377)."
        );

        let bare_join = format!("{} server.await;", "let _ =");
        assert!(
            !window.contains(&bare_join),
            "a spawned loopback server task is awaited without a bound. That await \
             never returns when the request under test was routed elsewhere, hanging \
             the whole test binary. Use `join_loopback_server(server)` (#3377)."
        );
    }

    // -------------------------------------------------------------------
    // #5036: identity-provider fetches behind a WAF
    // -------------------------------------------------------------------

    /// A mock IdP that answers like a WAF: 403 with an HTML page unless the
    /// request carries the SSO client's `User-Agent`.
    async fn waf_fronted_idp_5036() -> wiremock::MockServer {
        use wiremock::matchers::{header, method};
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("GET"))
            .and(header("user-agent", super::SSO_USER_AGENT))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"issuer": "https://idp.example.com"})),
            )
            .with_priority(1)
            .mount(&server)
            .await;
        wiremock::Mock::given(method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(403).set_body_raw(
                "<html><body>Request blocked by WAF rule-secret-42</body></html>",
                "text/html",
            ))
            .with_priority(2)
            .mount(&server)
            .await;
        server
    }

    /// The SSO client sends `User-Agent: artifact-keeper/<version>`.
    #[tokio::test]
    async fn test_sso_client_sends_a_user_agent_5036() {
        assert_eq!(
            super::SSO_USER_AGENT,
            format!("artifact-keeper/{}", env!("CARGO_PKG_VERSION"))
        );
        let server = waf_fronted_idp_5036().await;
        let resp = loopback_client_from(super::sso_client_builder())
            .get(server.uri())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        let requests = server.received_requests().await.unwrap();
        assert_eq!(
            requests[0]
                .headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok()),
            Some(super::SSO_USER_AGENT)
        );
        // A client without the header gets the WAF page (the mock is sound).
        let resp = loopback_test_client()
            .get(server.uri())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    }

    // -------------------------------------------------------------------
    // #5110: a default User-Agent on every outbound client
    // -------------------------------------------------------------------

    /// Every builder in this module sends `artifact-keeper/<version>`, and a
    /// per-request header (a repository's custom User-Agent) still wins.
    #[tokio::test]
    async fn test_every_client_builder_sends_the_default_user_agent_5110() {
        use wiremock::matchers::method;

        let expected = format!("artifact-keeper/{}", env!("CARGO_PKG_VERSION"));
        assert_eq!(super::DEFAULT_USER_AGENT, expected);

        // Built under the lock: a guard built while a sibling test has the
        // proxy variables set keeps its connector check after `no_proxy()`.
        let proxy_env_guard = PROXY_ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let builders = [
            ("base", base_client_builder()),
            ("internal", internal_service_client_builder()),
            ("webhook", webhook_client_builder()),
            ("sso", sso_client_builder()),
            ("plain", super::plain_client_builder()),
            ("large_object", super::large_object_client_builder(true)),
            (
                "server_side_copy",
                super::server_side_copy_client_builder(true),
            ),
        ];
        drop(proxy_env_guard);

        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("GET"))
            .respond_with(wiremock::ResponseTemplate::new(200))
            .mount(&server)
            .await;

        for (name, builder) in builders {
            let client = loopback_client_from(builder);
            client.get(server.uri()).send().await.unwrap();
            client
                .get(server.uri())
                .header(reqwest::header::USER_AGENT, "Custom/1.0")
                .send()
                .await
                .unwrap();

            let requests = server.received_requests().await.unwrap();
            let sent: Vec<_> = requests
                .iter()
                .rev()
                .take(2)
                .map(|r| r.headers.get("user-agent").and_then(|v| v.to_str().ok()))
                .collect();
            assert_eq!(
                sent,
                [Some("Custom/1.0"), Some(expected.as_str())],
                "{name} client must send the default User-Agent unless a request overrides it"
            );
        }
    }

    /// The clients that cannot use the SSRF-guarded builders (cloud metadata,
    /// presigned storage URLs, AWS control plane) start from
    /// [`super::plain_client_builder`]. A bare `reqwest::Client::builder()` or
    /// `Client::new()` in production code sends no User-Agent, so fail when one
    /// is added outside the tests of its file (#5110).
    ///
    /// The needles are assembled at runtime so this test does not match itself.
    #[test]
    fn test_production_code_builds_no_client_without_a_user_agent_5110() {
        fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    rust_files(&path, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    out.push(path);
                }
            }
        }

        let needles = [
            format!("{}{}", "reqwest::Client::", "builder()"),
            format!("{}{}", "reqwest::Client::", "new()"),
            format!("{}{}", "reqwest::Client", "Builder::new()"),
            format!("{}{}", "reqwest::", "get("),
        ];
        let src_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        rust_files(&src_dir, &mut files);

        let mut offenders = Vec::new();
        for path in files {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if name == "http_client.rs" || name.contains("tests") {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap();
            let production = src.split("#[cfg(test)]").next().unwrap();
            for needle in &needles {
                if production.contains(needle.as_str()) {
                    offenders.push(format!("{}: {needle}", path.display()));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "outbound clients must start from `http_client::plain_client_builder()` or \
             one of the SSRF-guarded builders so they send a User-Agent: {offenders:?}"
        );
    }

    /// A 403 HTML page from a discovery or JWKS fetch is reported by its
    /// status, not as invalid JSON, and the page itself stays out of the
    /// error (it goes to the server log only).
    #[tokio::test]
    async fn test_require_idp_success_reports_status_not_body_5036() {
        let server = waf_fronted_idp_5036().await;
        let resp = loopback_test_client()
            .get(server.uri())
            .send()
            .await
            .unwrap();
        let err = super::require_idp_success(resp, "OIDC discovery")
            .await
            .unwrap_err();
        assert_eq!(err, "OIDC discovery returned HTTP 403 Forbidden");
        assert!(!err.contains("rule-secret-42"), "{err}");

        let resp = loopback_client_from(super::sso_client_builder())
            .get(server.uri())
            .send()
            .await
            .unwrap();
        let resp = super::require_idp_success(resp, "OIDC discovery")
            .await
            .expect("2xx passes");
        let value: serde_json::Value = read_json_capped(resp, 1024).await.unwrap();
        assert_eq!(value["issuer"], "https://idp.example.com");
    }

    /// Token endpoint: an OAuth JSON error on a 400 is returned for the
    /// caller to report; a non-JSON non-2xx body fails early by status only.
    #[tokio::test]
    async fn test_read_idp_token_response_5036() {
        use wiremock::matchers::{method, path};
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(method("POST"))
            .and(path("/oauth-error"))
            .respond_with(
                wiremock::ResponseTemplate::new(400)
                    .set_body_json(serde_json::json!({"error": "invalid_grant"})),
            )
            .mount(&server)
            .await;
        wiremock::Mock::given(method("POST"))
            .and(path("/waf"))
            .respond_with(
                wiremock::ResponseTemplate::new(403)
                    .set_body_raw("<html>blocked rule-secret-42</html>", "text/html"),
            )
            .mount(&server)
            .await;
        wiremock::Mock::given(method("POST"))
            .and(path("/ok"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"id_token": "x"})),
            )
            .mount(&server)
            .await;
        wiremock::Mock::given(method("POST"))
            .and(path("/ok-not-json"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_string("<html>"))
            .mount(&server)
            .await;
        let post = |p: &str| {
            let url = format!("{}/{p}", server.uri());
            async move { loopback_test_client().post(url).send().await.unwrap() }
        };
        let what = "OIDC token endpoint";

        let v = super::read_idp_token_response(post("oauth-error").await, what)
            .await
            .expect("OAuth JSON error body is returned");
        assert_eq!(v["error"], "invalid_grant");
        let err = super::read_idp_token_response(post("waf").await, what)
            .await
            .unwrap_err();
        assert_eq!(err, "OIDC token endpoint returned HTTP 403 Forbidden");
        assert!(!err.contains("rule-secret-42"), "{err}");
        let v = super::read_idp_token_response(post("ok").await, what)
            .await
            .unwrap();
        assert_eq!(v["id_token"], "x");
        let err = super::read_idp_token_response(post("ok-not-json").await, what)
            .await
            .unwrap_err();
        assert!(err.contains("invalid JSON"), "{err}");
    }

    #[test]
    fn test_idp_body_snippet_is_short_and_single_line_5036() {
        let body = format!("<html>\n\r\t\u{2028}\u{202E}{}", "x".repeat(4096));
        let snippet = super::idp_body_snippet(body.as_bytes());
        assert!(
            snippet.chars().count() <= super::IDP_ERROR_SNIPPET_BYTES,
            "{snippet}"
        );
        assert!(snippet.ends_with("xxx"), "{snippet}");
        assert!(!snippet.chars().any(char::is_control), "{snippet}");
        assert!(!snippet.contains(['\u{2028}', '\u{202E}']), "{snippet}");
    }

    /// A credential may follow a redirect on the same origin and the plain
    /// `http` to `https` upgrade of the same host, nothing else.
    #[test]
    fn test_leaves_origin() {
        let leaves = |from: &str, to: &str| {
            super::leaves_origin(
                &reqwest::Url::parse(from).expect("from"),
                &reqwest::Url::parse(to).expect("to"),
            )
        };
        for (from, to) in [
            ("https://a.example/x", "https://a.example/y"),
            ("https://a.example/x", "https://a.example:443/y"),
            ("http://a.example/x", "https://a.example/x"),
        ] {
            assert!(!leaves(from, to), "{from} -> {to}");
        }
        for (from, to) in [
            ("https://a.example/x", "https://b.example/x"),
            ("https://a.example/x", "https://a.example.b.example/x"),
            ("https://a.example/x", "https://a.example:8443/x"),
            ("https://a.example/x", "http://a.example/x"),
            ("http://a.example:8080/x", "https://a.example/x"),
            ("http://a.example/x", "https://a.example:8443/x"),
        ] {
            assert!(leaves(from, to), "{from} -> {to}");
        }
    }
}
