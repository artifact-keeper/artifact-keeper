//! Per-download telemetry context (#2365).
//!
//! [`DownloadContext`] carries the resolved client IP, authenticated user,
//! and user agent for a download request, so every format handler records
//! real attribution into `download_statistics` instead of the historical
//! `'0.0.0.0'` sentinel with no user.
//!
//! Client-IP resolution reuses the rate limiter's trusted-proxy contract
//! ([`resolve_client_ip_addr`], #2023): the socket peer is authoritative and
//! `X-Forwarded-For` is believed only when the peer is inside a configured
//! `RATE_LIMIT_TRUSTED_PROXY_CIDRS` range. When nothing resolves, the IP is
//! recorded as NULL — never a sentinel value.

use std::convert::Infallible;
use std::net::IpAddr;

use axum::{
    async_trait,
    extract::FromRequestParts,
    http::{header, request::Parts, HeaderMap},
};
use uuid::Uuid;

use crate::services::app_state::SharedState;
use crate::services::caller_identity::AuthExtension;
use crate::util::cidr::CidrRange;

/// Telemetry attribution for a single download request.
///
/// Extracted via [`FromRequestParts`], so handlers add a `ctx:
/// DownloadContext` parameter and pass it to
/// [`crate::services::artifact_service::record_download`]. Extraction is
/// infallible: an anonymous request yields `user_id: None` and an
/// unresolvable client yields `client_ip: None` — recording stays
/// best-effort and never rejects the download.
#[derive(Debug, Clone, Default)]
pub struct DownloadContext {
    /// Resolved client IP (trusted-proxy-aware), `None` when unresolvable.
    pub client_ip: Option<IpAddr>,
    /// Authenticated principal, `None` for anonymous downloads.
    pub user_id: Option<Uuid>,
    /// The request's `User-Agent` header, when present and valid UTF-8.
    pub user_agent: Option<String>,
    /// True when the request method is `HEAD`. axum's `get(handler)` auto-
    /// dispatches `HEAD` to the same GET handler, which then runs its full
    /// serve path (including the shared recorders) even though no body is
    /// returned. Recording keys off this flag so a `HEAD` — a metadata probe
    /// that serves no bytes — never writes a `download_statistics` row
    /// (#2260 §5). Synthesized (non-request) contexts leave this `false`.
    pub is_head: bool,
}

impl DownloadContext {
    /// This context with the principal a handler authenticated itself, for a
    /// surface outside the auth middlewares (`/v2`). `None` keeps the
    /// extracted user.
    pub(crate) fn attributed_to(&self, user_id: Option<Uuid>) -> Self {
        Self {
            user_id: user_id.or(self.user_id),
            ..self.clone()
        }
    }

    /// Build a context from bare request parts. Pure and synchronous so the
    /// resolution rules are unit-testable without an Axum runtime.
    pub(crate) fn from_parts_inner(
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        auth: Option<&AuthExtension>,
        trusted_proxies: &[CidrRange],
    ) -> Self {
        Self {
            client_ip: resolve_client_ip_addr(headers, peer, trusted_proxies),
            user_id: auth.map(|a| a.user_id),
            // The User-Agent header is the ONLY attacker-controlled free string
            // that flows from this context into the `download_statistics` row;
            // clamp it to the column width (VARCHAR(512), mig 004) at capture
            // so an oversized value can never fail the (batched) INSERT
            // downstream. The other recorded fields are structurally bounded:
            // `client_ip` is a parsed `IpAddr` (<= 45 chars textual) and
            // `user_id` is a UUID. See #2522 batching.
            user_agent: headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .map(|ua| {
                    crate::services::download_event_dispatch::clamp_user_agent(ua.to_string())
                }),
            // Method-agnostic constructor: callers that care about HEAD set the
            // flag from the request method (see the `FromRequestParts` impl).
            is_head: false,
        }
    }
}

#[async_trait]
impl FromRequestParts<SharedState> for DownloadContext {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &SharedState,
    ) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|ci| ci.0.ip());
        // `optional_auth_middleware` inserts `Option<AuthExtension>`; the
        // required-auth middlewares insert a bare `AuthExtension`. Accept
        // either so the context works under both nests.
        let auth = parts
            .extensions
            .get::<Option<AuthExtension>>()
            .and_then(|opt| opt.as_ref())
            .or_else(|| parts.extensions.get::<AuthExtension>());
        let mut ctx = Self::from_parts_inner(
            &parts.headers,
            peer,
            auth,
            &state.config.rate_limit_trusted_proxy_cidrs,
        );
        // A HEAD served through an axum `get()` route runs the GET handler and
        // its recorders; flag it so `record_download` skips the write (#2260).
        ctx.is_head = parts.method == axum::http::Method::HEAD;
        Ok(ctx)
    }
}

/// First `X-Forwarded-For` token, trimmed, as a string (may be a hostname or
/// otherwise non-parseable). `None` when the header is absent or empty. Used
/// only by the no-`ConnectInfo` (test-harness) fallback in
/// [`resolve_client_ip_addr`]; trusted-proxy resolution never takes the
/// leftmost token — see [`rightmost_untrusted_xff_token`]
/// (GHSA-8jm4-4x6c-6787).
fn first_xff_token_in(headers: &axum::http::HeaderMap) -> Option<&str> {
    headers
        .get("x-forwarded-for")?
        .to_str()
        .ok()?
        .split(',')
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// Rightmost `X-Forwarded-For` token that is NOT itself a trusted proxy —
/// the right-side-aware client-IP selection for GHSA-8jm4-4x6c-6787.
///
/// ⚠️ This walk is sound ONLY when every trusted proxy APPENDS the
/// downstream peer it observed (Caddy in the default compose deployment
/// does). Behind a proxy that passes client-supplied XFF through untouched
/// — or a SNAT that destroyed the real peer before the proxy saw it — the
/// selected token is attacker-controlled, and nothing in the request can
/// detect that. The result therefore feeds availability/attribution
/// consumers ONLY (rate-limit keying, upload guard, telemetry). It MUST
/// NOT feed authorization (permission `allowed_cidrs`, #1849) or
/// auth-audit IP attribution: those consume
/// [`super::client_ip::current_verified_client_ip`], which fails closed
/// unless the operator asserts the appending topology via
/// `XFF_TRUSTED_FOR_AUTHZ`.
///
/// Trusted appending proxies (Caddy in the default compose deployment)
/// preserve any client-supplied `XFF` prefix and append the address they
/// actually observed, so the LEFTMOST token is attacker-controlled while the
/// RIGHT side of the chain is appended by hops we trust. Walk the tokens
/// right-to-left from the immediate peer: skip tokens inside a trusted-proxy
/// CIDR (appends by hops in our own chain) and select the first token outside
/// every trusted range — the address the outermost trusted proxy observed for
/// the downstream client.
///
/// An attacker prefix token can never be selected: it always sits LEFT of the
/// trusted proxy's own append, and the walk stops at the first non-trusted
/// token from the right. A non-empty token that fails to parse as an `IpAddr`
/// aborts the walk (`None` → caller falls back to the TCP peer) rather than
/// diving further left into attacker-controlled text; empty tokens carry no
/// information and are skipped. `None` is also returned when every token is
/// trusted (no client IP recoverable from the header).
///
/// ⚠️ Walks **every** `X-Forwarded-For` field line, last line first, not just
/// the first one (#3372). RFC 9110 §5.2 makes repeated field lines equivalent
/// to the comma-joined value *in order*, and proxies differ in which they
/// emit: Caddy merges into one line, but HAProxy (`option forwardfor`), Go
/// `net/http` reverse proxies and some Envoy configurations `Add` a second
/// line. Reading only `headers.get()` there returns the ATTACKER's line —
/// theirs arrives first — and the walk never sees the trusted proxy's own
/// append, leaving GHSA-8jm4-4x6c-6787 unmitigated for those topologies.
///
/// Tokens are stripped of an optional `:port` suffix and `[..]` brackets
/// before parsing: Azure Application Gateway appends `1.2.3.4:5678` and some
/// proxies append `[2001:db8::1]`, and treating either as unparseable aborted
/// the walk and silently collapsed every client onto the shared peer bucket.
/// Strip the decorations real proxies add to an `X-Forwarded-For` token so it
/// parses as a bare `IpAddr`: surrounding whitespace, `[..]` brackets around an
/// IPv6 literal, and a trailing `:port`.
///
/// A bare IPv6 address contains multiple colons and must NOT be truncated at
/// one, so a `:port` is only stripped when the remainder still looks like an
/// address (bracketed form, or a single colon as in `1.2.3.4:5678`).
pub(crate) fn normalize_xff_token(token: &str) -> &str {
    let t = token.trim();
    if let Some(rest) = t.strip_prefix('[') {
        // `[2001:db8::1]` or `[2001:db8::1]:443`
        if let Some(end) = rest.find(']') {
            return &rest[..end];
        }
        return t;
    }
    if t.matches(':').count() == 1 {
        // `1.2.3.4:5678` — an IPv4 address with a port. A bare IPv6 always
        // has two or more colons, so this cannot truncate one.
        if let Some((host, _port)) = t.rsplit_once(':') {
            return host;
        }
    }
    t
}

pub(crate) fn rightmost_untrusted_xff_token(
    headers: &axum::http::HeaderMap,
    trusted_proxies: &[CidrRange],
) -> Option<IpAddr> {
    // Last field line first, then tokens right-to-left within each line.
    let lines: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if lines.is_empty() {
        return None;
    }
    for token in lines.iter().rev().flat_map(|line| line.split(',').rev()) {
        let token = normalize_xff_token(token);
        if token.is_empty() {
            continue;
        }
        match token.parse::<IpAddr>() {
            // Trusted proxy hop: keep walking left toward the client.
            Ok(ip) if trusted_proxies.iter().any(|cidr| cidr.contains(ip)) => continue,
            // First non-trusted IP from the right: the client as observed by
            // the outermost trusted proxy.
            Ok(ip) => return Some(ip),
            // Unparseable token: the chain is not a well-formed trusted
            // append; bail to the TCP peer instead of trusting text further
            // left.
            Err(_) => return None,
        }
    }
    None
}

/// Core client-IP resolution over bare request parts (#2365).
///
/// Same trusted-proxy contract as [`extract_client_ip_addr`], which delegates
/// here: the socket `peer` is authoritative; `X-Forwarded-For` overrides it
/// **only** when the peer falls inside a configured trusted-proxy CIDR
/// (#2023), and then the client is the rightmost token outside the trusted
/// ranges — never the attacker-controlled leftmost token
/// (GHSA-8jm4-4x6c-6787, see [`rightmost_untrusted_xff_token`]). With no peer
/// at all (test harness / pre-`ConnectInfo` topology), a parseable `XFF`
/// first token is a last-resort fallback. Returns `None` when nothing
/// resolves — callers must record "unknown", never a sentinel.
///
/// ⚠️ The XFF walk is sound ONLY behind proxies confirmed to APPEND the
/// downstream peer they observed; otherwise the result can be
/// attacker-controlled (see [`rightmost_untrusted_xff_token`]). This
/// function feeds availability/attribution consumers (rate-limit keying,
/// upload guard, telemetry) and MUST NOT feed authorization (permission
/// `allowed_cidrs`, #1849) or auth-audit IP attribution — use
/// [`super::client_ip::current_verified_client_ip`] there, which fails
/// closed behind trusted proxies unless the operator sets
/// `XFF_TRUSTED_FOR_AUTHZ`.
pub(crate) fn resolve_client_ip_addr(
    headers: &axum::http::HeaderMap,
    peer: Option<IpAddr>,
    trusted_proxies: &[CidrRange],
) -> Option<IpAddr> {
    if let Some(peer) = peer {
        // Believe XFF only when the immediate peer is a trusted proxy.
        if trusted_proxies.iter().any(|cidr| cidr.contains(peer)) {
            // GHSA-8jm4-4x6c-6787: select the rightmost non-trusted token,
            // NOT the leftmost. An appending trusted proxy preserves any
            // client-supplied XFF prefix, so the leftmost token is attacker-
            // controlled; the proxy's own append sits on the right. On any
            // parse/trust failure the walk yields None and the real TCP peer
            // remains the key.
            if let Some(ip) = rightmost_untrusted_xff_token(headers, trusted_proxies) {
                return Some(ip);
            }
        }
        // Untrusted peer (or trusted peer with no/unparseable/all-trusted
        // XFF): the real TCP peer is the key.
        return Some(peer);
    }

    // No ConnectInfo (test harness / pre-ConnectInfo topology): fall back to a
    // parseable XFF first token so keying still distinguishes callers.
    if let Some(first) = first_xff_token_in(headers) {
        if let Ok(ip) = first.parse::<IpAddr>() {
            return Some(ip);
        }
    }
    None
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::access_scope::AccessScope;

    fn auth_ext(user_id: Uuid) -> AuthExtension {
        AuthExtension {
            user_id,
            username: "downloader".to_string(),
            email: "downloader@test.com".to_string(),
            is_admin: false,
            is_api_token: false,
            is_service_account: false,
            scopes: None,
            allowed_repo_ids: AccessScope::Admin,
            iat_ms: None,
        }
    }

    fn trusted_loopback() -> Vec<CidrRange> {
        vec![CidrRange::parse("127.0.0.0/8").unwrap()]
    }

    #[test]
    fn test_context_trusted_proxy_peer_takes_xff_ip() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
        headers.insert(header::USER_AGENT, "npm/10.2.0".parse().unwrap());
        let ctx = DownloadContext::from_parts_inner(
            &headers,
            Some("127.0.0.1".parse().unwrap()),
            None,
            &trusted_loopback(),
        );
        assert_eq!(ctx.client_ip, Some("203.0.113.9".parse().unwrap()));
        assert_eq!(ctx.user_agent.as_deref(), Some("npm/10.2.0"));
    }

    /// An oversized User-Agent is clamped to the `download_statistics`
    /// column width (VARCHAR(512)) at capture, so one crafted request can
    /// never make the batched stats INSERT fail and take co-batched rows
    /// with it (#2522 batching hardening).
    #[test]
    fn test_context_oversized_user_agent_is_clamped_to_column_width() {
        let mut headers = HeaderMap::new();
        let long_ua = "u".repeat(601);
        headers.insert(header::USER_AGENT, long_ua.parse().unwrap());
        let ctx = DownloadContext::from_parts_inner(&headers, None, None, &[]);
        let ua = ctx.user_agent.expect("user agent captured");
        assert_eq!(ua.chars().count(), 512);
        assert!(long_ua.starts_with(&ua));
    }

    #[test]
    fn test_context_untrusted_peer_ignores_spoofed_xff() {
        // #2023: an untrusted peer cannot steer attribution via XFF.
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "203.0.113.9".parse().unwrap());
        let ctx = DownloadContext::from_parts_inner(
            &headers,
            Some("198.51.100.20".parse().unwrap()),
            None,
            &trusted_loopback(),
        );
        assert_eq!(ctx.client_ip, Some("198.51.100.20".parse().unwrap()));
    }

    #[test]
    fn test_context_no_peer_falls_back_to_parseable_xff_else_none() {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", "192.0.2.33".parse().unwrap());
        let ctx = DownloadContext::from_parts_inner(&headers, None, None, &[]);
        assert_eq!(ctx.client_ip, Some("192.0.2.33".parse().unwrap()));

        let ctx = DownloadContext::from_parts_inner(&HeaderMap::new(), None, None, &[]);
        assert_eq!(
            ctx.client_ip, None,
            "unresolvable must be None, not 0.0.0.0"
        );
    }

    #[test]
    fn test_context_anonymous_user_is_none_and_authed_user_is_captured() {
        let anonymous = DownloadContext::from_parts_inner(&HeaderMap::new(), None, None, &[]);
        assert_eq!(anonymous.user_id, None);

        let uid = Uuid::new_v4();
        let auth = auth_ext(uid);
        let authed = DownloadContext::from_parts_inner(&HeaderMap::new(), None, Some(&auth), &[]);
        assert_eq!(authed.user_id, Some(uid));
    }

    #[test]
    fn test_context_user_agent_none_when_absent() {
        let ctx = DownloadContext::from_parts_inner(&HeaderMap::new(), None, None, &[]);
        assert_eq!(ctx.user_agent, None);
    }
}
