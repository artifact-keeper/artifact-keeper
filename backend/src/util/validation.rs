//! Shared input validation helpers.
//!
//! Centralizes URL and other validation logic used across multiple handlers
//! and services so that SSRF / injection rules are defined in one place.
//!
//! # Defense layers
//!
//! 1. [`validate_outbound_url`] is the entry point for handlers/services that
//!    receive a URL from a client (e.g. webhook URL, remote repo URL,
//!    upstream config.json `dl` field). Reject before the request ever
//!    issues.
//! 2. The redirect policy on the shared HTTP client (see
//!    `crate::services::http_client::base_client_builder`) calls
//!    [`is_blocked_url`] on every redirect hop. This closes the
//!    redirect-follow bypass — without it, an upstream returning
//!    `302 Location: http://[::ffff:127.0.0.1]/` would defeat layer 1.
//! 3. Under an environment proxy (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`,
//!    either case) the guarded clients resolve and check every destination
//!    they would hand to the proxy, refusing one that does not resolve,
//!    since the connect-time resolver never sees a proxied destination
//!    (#5459; `services::env_proxy_guard`).
//! 4. Egress NetworkPolicy at the cluster layer is a defense-in-depth
//!    follow-up tracked separately.
//!
//! # Residual gaps
//!
//! DNS rebinding: a hostname that resolves to a public IP at validation
//! time and a private IP at fetch time is not caught by string-based
//! validation. Mitigation requires a custom DNS resolver or pinning the
//! resolved IP via `reqwest`'s `resolve_to_addrs`. Tracked as a follow-up.
//!
//! Proxied destinations: a proxy resolves the destination name itself, so
//! the check in layer 3 cannot bind the proxy to the address it saw. An
//! answer that changes between that check and the proxy's own lookup is
//! for the proxy's destination policy to refuse.

use crate::error::{AppError, Result};
use metrics::counter;

/// Validate that a repository key is safe and well-formed.
pub(crate) fn validate_repository_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > 128 {
        return Err(AppError::Validation(
            "Repository key must be between 1 and 128 characters".to_string(),
        ));
    }
    if !key
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(AppError::Validation(
            "Repository key must contain only alphanumeric characters, hyphens, underscores, and dots".to_string(),
        ));
    }
    if key.starts_with('.') || key.starts_with('-') {
        return Err(AppError::Validation(
            "Repository key must not start with a dot or hyphen".to_string(),
        ));
    }
    if key.contains("..") {
        return Err(AppError::Validation(
            "Repository key must not contain consecutive dots".to_string(),
        ));
    }
    Ok(())
}


/// IPv6 link-local prefix `fe80::/10`. The mask covers the top 10 bits.
const IPV6_LINK_LOCAL_MASK: u16 = 0xffc0;
const IPV6_LINK_LOCAL_PREFIX: u16 = 0xfe80;

/// IPv6 unique-local prefix `fc00::/7`. The mask covers the top 7 bits.
const IPV6_UNIQUE_LOCAL_MASK: u16 = 0xfe00;
const IPV6_UNIQUE_LOCAL_PREFIX: u16 = 0xfc00;

/// IPv4 carrier-grade NAT prefix `100.64.0.0/10` (RFC 6598). The mask
/// covers the top 10 bits (full first octet 100, plus top 2 bits of the
/// second octet = 0b01).
const CGNAT_SECOND_OCTET_MASK: u8 = 0xc0;
const CGNAT_SECOND_OCTET_PREFIX: u8 = 0x40;

/// Cloud-provider metadata IPs that fall outside RFC1918 / link-local.
/// Each entry is a single-IP block. The Alibaba metadata IP lives inside
/// `100.64.0.0/10`; the whole CGNAT range is now blocked by default (see
/// [`is_blocked_ipv4`]), but this single-IP entry is retained as a hard
/// block so the metadata endpoint stays unreachable even when an operator
/// allowlists a containing CGNAT CIDR.
const CLOUD_METADATA_IPS: &[[u8; 4]] = &[
    [192, 0, 0, 192],     // Oracle Cloud Infrastructure
    [100, 100, 100, 200], // Alibaba Cloud
];

/// Hostname blocklist. Both the literal entry and `*.<entry>` forms are
/// blocked. Lowercased before comparison. IP literals (e.g.
/// `169.254.169.254`) are deliberately NOT here — the IP check below
/// covers them and includes their bypass forms (IPv4-mapped IPv6, etc).
const BLOCKED_HOSTS: &[&str] = &[
    "localhost",
    "metadata.google.internal",
    "metadata.azure.com",
    "metadata.tencentyun.com",
    "metadata.oraclecloud.com",
    "metadata.platformequinix.com",
    "backend",
    "postgres",
    "redis",
    "opensearch",
    "trivy",
];

/// Reason a URL was blocked. Returned by [`is_blocked_url`] so callers
/// (validators and the redirect policy) can surface a useful error
/// message and emit a labeled metric.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BlockReason {
    Hostname(String),
    Ip(std::net::IpAddr),
    /// A host name that did not resolve, where an unresolvable destination
    /// is refused rather than left to connect time (a proxied destination,
    /// #5459).
    /// The cause is `None` when no lookup ran (an unreadable destination).
    Unresolved(String, Option<UnresolvedCause>),
}

/// Why a [`BlockReason::Unresolved`] host did not resolve, for the log line
/// (#6578). Never part of a response body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum UnresolvedCause {
    /// The lookup did not finish within its budget.
    TimedOut,
    /// The resolver failed, with its text ("Name or service not known",
    /// "Temporary failure in name resolution").
    ResolverError(String),
    /// The resolver answered without an address.
    NoAddresses,
}

impl std::fmt::Display for UnresolvedCause {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            UnresolvedCause::TimedOut => f.write_str("lookup timed out"),
            UnresolvedCause::ResolverError(err) => write!(f, "resolver error: {err}"),
            UnresolvedCause::NoAddresses => f.write_str("no addresses"),
        }
    }
}

impl BlockReason {
    /// Short metric label, suitable for a Prometheus `reason` dimension.
    pub(crate) fn metric_label(&self) -> &'static str {
        match self {
            BlockReason::Hostname(_) => "hostname",
            BlockReason::Ip(_) => "ip",
            BlockReason::Unresolved(..) => "unresolved",
        }
    }

    /// Why the host did not resolve, for an [`BlockReason::Unresolved`].
    pub(crate) fn unresolved_cause(&self) -> Option<&UnresolvedCause> {
        match self {
            BlockReason::Unresolved(_, cause) => cause.as_ref(),
            _ => None,
        }
    }
}

/// Which validator path is calling. Each path consults a distinct
/// "allow private IPs" env var so a test cluster that needs to relax one
/// surface does not accidentally relax the other. Issue #1435.
///
/// - [`OutboundUrlContext::Upstream`] reads `UPSTREAM_ALLOW_PRIVATE_IPS`.
///   Use for remote-repository upstream URLs and any other "the backend
///   fetches a package on behalf of a client" path.
/// - [`OutboundUrlContext::Webhook`] reads `WEBHOOK_ALLOW_PRIVATE_IPS`.
///   Use for webhook delivery target URLs.
/// - [`OutboundUrlContext::SsoDiscovery`] reads `SSO_ALLOW_PRIVATE_IPS`.
///   Use for OIDC discovery / token / JWKS / userinfo fetches against a
///   *configured, trusted* identity provider. Kept separate (issue #1891)
///   so a deployment with an internal Keycloak at an RFC1918 address can
///   reach its IdP without also relaxing the upstream-proxy or webhook
///   SSRF guards, which take arbitrary client-influenced URLs.
///
/// The named-CIDR allowlist (`AK_SSRF_ALLOW_PRIVATE_CIDRS`) is shared
/// across all contexts because it is a positive allowlist that operators
/// curate explicitly; widening it is an opt-in action, not a per-surface
/// relaxation. For SSO this is the preferred, narrowest knob: scope it to
/// the IdP host/CIDR (e.g. `AK_SSRF_ALLOW_PRIVATE_CIDRS=10.10.0.8/32`)
/// rather than enabling the blanket `SSO_ALLOW_PRIVATE_IPS` toggle. For the
/// webhook and SSO contexts a set blanket toggle is honoured even when the
/// list is also configured (#4428, #4474); see [`private_ip_allowed_by`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundUrlContext {
    /// Remote-proxy / upstream fetch path.
    Upstream,
    /// Webhook delivery target path.
    Webhook,
    /// OIDC/SSO discovery, token, JWKS and userinfo fetch path against a
    /// configured identity provider.
    SsoDiscovery,
    /// Operator-configured, trusted internal-service endpoints (e.g. the
    /// scanner-adapter `TRIVY_ADAPTER_URL`, Dependency-Track, OpenSCAP).
    ///
    /// These URLs come from server configuration, not from any
    /// attacker/user-influenceable input, so RFC1918 / CGNAT / IPv6
    /// unique-local addresses are permitted unconditionally (the normal
    /// in-cluster / private-network topology) WITHOUT requiring the
    /// `AK_SSRF_ALLOW_PRIVATE_CIDRS` allowlist or a per-surface blanket
    /// toggle. The cloud-metadata / loopback / link-local hard-blocks still
    /// apply (see [`is_hard_blocked_ipv4`] and [`is_blocked_ipv6`]), so a
    /// misconfigured or redirect-pivoted internal client still cannot reach
    /// a metadata endpoint or the loopback interface. This context has no
    /// env var — the [`private_ip_allowed`] short-circuit permits private
    /// addresses before any env var is consulted (issue #2389).
    TrustedInternal,
}

impl OutboundUrlContext {
    /// The `surface` label of `ak_ssrf_blocks_total` for this trust class
    /// (#4676).
    pub(crate) fn ssrf_surface(self) -> &'static str {
        match self {
            OutboundUrlContext::Upstream => "upstream",
            OutboundUrlContext::Webhook => "webhook",
            OutboundUrlContext::SsoDiscovery => "sso",
            OutboundUrlContext::TrustedInternal => "internal",
        }
    }

    /// Name of the env var that, when set to a truthy value, exempts
    /// RFC1918 / IPv6 unique-local addresses for this context.
    fn env_var(self) -> &'static str {
        match self {
            OutboundUrlContext::Upstream => "UPSTREAM_ALLOW_PRIVATE_IPS",
            OutboundUrlContext::Webhook => "WEBHOOK_ALLOW_PRIVATE_IPS",
            OutboundUrlContext::SsoDiscovery => "SSO_ALLOW_PRIVATE_IPS",
            // TrustedInternal permits private addresses via the
            // `private_ip_allowed` short-circuit, so this env var is never
            // consulted. Name an undefined var so that even a hypothetical
            // future caller reaching this arm falls through to "blocked"
            // (fail-closed) rather than panicking.
            OutboundUrlContext::TrustedInternal => "AK_TRUSTED_INTERNAL_ALLOW_PRIVATE_IPS",
        }
    }
}

/// Validate that a URL is safe for the server to contact (anti-SSRF) in
/// the upstream / remote-proxy context. Reads `UPSTREAM_ALLOW_PRIVATE_IPS`
/// for the private-IP relaxation toggle.
///
/// Rejects private/internal IPs, known cloud metadata endpoints, and
/// Docker-internal service hostnames. `label` is used in error messages
/// (e.g. "Remote instance URL", "PyPI upstream file URL").
///
/// For webhook URLs use [`validate_outbound_webhook_url`] which reads
/// the separate `WEBHOOK_ALLOW_PRIVATE_IPS` env var so test clusters
/// can relax one surface without defeating the SSRF guard on the other.
pub fn validate_outbound_url(url_str: &str, label: &str) -> Result<()> {
    validate_outbound_url_with(url_str, label, OutboundUrlContext::Upstream)
}

/// Validate a webhook delivery target URL (anti-SSRF). Reads
/// `WEBHOOK_ALLOW_PRIVATE_IPS` for the private-IP relaxation toggle.
///
/// Functionally identical to [`validate_outbound_url`] except for which
/// env var gates the RFC1918 / IPv6 unique-local relaxation. Split out
/// in issue #1435 so a test cluster that enables webhook tests against a
/// local mock receiver does not also relax the SSRF guard for remote
/// proxy upstream URLs (and vice versa).
pub fn validate_outbound_webhook_url(url_str: &str, label: &str) -> Result<()> {
    validate_outbound_url_with(url_str, label, OutboundUrlContext::Webhook)
}

/// Validate an OIDC/SSO endpoint URL (discovery, token, JWKS, userinfo)
/// for a *configured, trusted* identity provider (anti-SSRF). Reads
/// `SSO_ALLOW_PRIVATE_IPS` for the private-IP relaxation toggle, and also
/// honors the shared `AK_SSRF_ALLOW_PRIVATE_CIDRS` allowlist.
///
/// Split out in issue #1891: the SSRF hardening in #1832 validated these
/// fetches with the `Upstream` context, so an internal-Keycloak / private
/// IdP deployment could only log in by setting `UPSTREAM_ALLOW_PRIVATE_IPS`
/// — which also reopens the remote-proxy upstream surface to arbitrary
/// private IPs. This dedicated context lets the configured IdP at a private
/// address be reachable without that side effect. The metadata / loopback /
/// link-local hard-blocks still apply (see [`is_hard_blocked_ipv4`]).
///
/// When a request is blocked because the target resolved to a private /
/// internal address, the returned error names the config knobs the
/// operator can use, so the failure is actionable instead of opaque (see
/// [`blocked_ip_message`]).
pub fn validate_outbound_sso_url(url_str: &str, label: &str) -> Result<()> {
    validate_outbound_url_with(url_str, label, OutboundUrlContext::SsoDiscovery)
}

/// Validate an **operator-configured, trusted internal endpoint** URL
/// (anti-SSRF) in the [`OutboundUrlContext::TrustedInternal`] trust class:
/// RFC1918 / CGNAT / IPv6 unique-local addresses are permitted
/// unconditionally, while cloud-metadata, loopback, link-local and
/// unspecified addresses stay hard-blocked.
///
/// Added for the per-repository egress proxy (#2469 / #2811). A corporate
/// egress proxy legitimately lives on the internal network — requiring an
/// `AK_SSRF_ALLOW_PRIVATE_CIDRS` entry just to name it would make the feature
/// unusable in exactly the segmented-network deployments it exists for — but
/// the hard-blocks are what stop the proxy field from becoming an SSRF
/// primitive (a metadata reader or a loopback port-scan oracle).
///
/// This must ONLY be used for values that come from operator configuration
/// (the writer is gated on repository `admin`), never for
/// attacker-influenceable targets, which keep using [`validate_outbound_url`].
pub fn validate_outbound_internal_url(url_str: &str, label: &str) -> Result<()> {
    validate_outbound_url_with(url_str, label, OutboundUrlContext::TrustedInternal)
}

/// Validate an LDAP server URL (`ldap://` or `ldaps://`) against the SSRF
/// allowlist, reusing the same blocked-host / private-IP rules as
/// [`validate_outbound_url`]. Split out because the shared validator
/// rejects any non-http(s) scheme (so the LDAP schemes cannot be passed
/// through it) and because LDAP uses the `Upstream` context so the
/// existing `UPSTREAM_ALLOW_PRIVATE_IPS` / `AK_SSRF_ALLOW_PRIVATE_CIDRS`
/// operator escape hatches relax it uniformly.
///
/// This checks the string / literal-IP form (and, for DNS names, the
/// resolution at validation time, like [`is_blocked_url_in`]). The
/// connect-time resolved-IP re-check is done by the connectivity probe
/// via [`is_blocked_resolved_ip`] so already-stored configs and the
/// DNS-rebind window are also covered.
pub fn validate_outbound_ldap_url(url_str: &str, label: &str) -> Result<()> {
    let remainder = if let Some(rest) = url_str.strip_prefix("ldaps://") {
        rest
    } else if let Some(rest) = url_str.strip_prefix("ldap://") {
        rest
    } else {
        return Err(AppError::Validation(format!(
            "{} must use ldap or ldaps",
            label
        )));
    };

    // Keep only the authority (drop any path/query/fragment and userinfo),
    // then extract the host (bracket-aware for IPv6 literals).
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or(remainder);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = ldap_authority_host(authority);
    if host.is_empty() {
        return Err(AppError::Validation(format!("{} must have a host", label)));
    }

    if let Some(reason) = is_blocked_host_str(host, OutboundUrlContext::Upstream) {
        record_block(label, &reason, "ldap");
        return Err(block_reason_to_error(
            label,
            reason,
            OutboundUrlContext::Upstream,
        ));
    }

    Ok(())
}

/// Extract the host portion (keeping IPv6 brackets) from an LDAP
/// `host[:port]` authority. Bracket-aware so `[::1]:389` yields `[::1]`
/// rather than splitting inside the address.
fn ldap_authority_host(authority: &str) -> &str {
    if authority.starts_with('[') {
        // IPv6 literal: host runs up to and including the closing bracket.
        if let Some(end) = authority.find(']') {
            return &authority[..=end];
        }
        return authority;
    }
    match authority.rsplit_once(':') {
        Some((h, _)) => h,
        None => authority,
    }
}

/// True when a resolved IP must not be contacted from the server in the
/// upstream context (honors `UPSTREAM_ALLOW_PRIVATE_IPS` /
/// `AK_SSRF_ALLOW_PRIVATE_CIDRS`). Used by the LDAP `/test` connectivity
/// probe to re-check the resolved address before opening a socket, which
/// closes the literal-IP and hostname-resolution (DNS) port-scan oracle
/// for already-stored configs.
pub fn is_blocked_resolved_ip(ip: std::net::IpAddr) -> bool {
    is_blocked_ip_in(ip, OutboundUrlContext::Upstream)
}

/// Connect-time resolved-IP check for the [`OutboundUrlContext::TrustedInternal`]
/// context: RFC1918 / CGNAT / IPv6 unique-local are permitted (operator config,
/// not attacker input) while cloud-metadata, loopback, link-local and
/// unspecified addresses stay hard-blocked. Used by the internal-service HTTP
/// client's SSRF DNS resolver so a private-network scanner-adapter is reachable
/// without relaxing the upstream/proxy guard (issue #2389).
pub fn is_blocked_resolved_ip_internal(ip: std::net::IpAddr) -> bool {
    is_blocked_ip_in(ip, OutboundUrlContext::TrustedInternal)
}

/// Connect-time resolved-IP check for the [`OutboundUrlContext::Webhook`]
/// context: honors the same `WEBHOOK_ALLOW_PRIVATE_IPS` /
/// `AK_SSRF_ALLOW_PRIVATE_CIDRS` relaxations as the validation-time check,
/// so a deployment that has opted webhook delivery into private-IP targets
/// is not re-blocked by the SSRF DNS resolver (issue #2380). With no toggle
/// set this is exactly as strict as the upstream context (fail-closed), and
/// the cloud-metadata / loopback / link-local hard-blocks are never relaxed.
pub fn is_blocked_resolved_ip_webhook(ip: std::net::IpAddr) -> bool {
    is_blocked_ip_in(ip, OutboundUrlContext::Webhook)
}

/// Connect-time resolved-IP check for the [`OutboundUrlContext::SsoDiscovery`]
/// context: honors `SSO_ALLOW_PRIVATE_IPS` / `AK_SSRF_ALLOW_PRIVATE_CIDRS`
/// so a configured IdP on a private network stays reachable at connect time
/// once the operator has opted in (issue #2380). With no toggle set this is
/// exactly as strict as the upstream context (fail-closed), and the
/// cloud-metadata / loopback / link-local hard-blocks are never relaxed.
pub fn is_blocked_resolved_ip_sso(ip: std::net::IpAddr) -> bool {
    is_blocked_ip_in(ip, OutboundUrlContext::SsoDiscovery)
}

/// Common implementation shared by the per-context validators. The
/// `ctx` selects which env var the private-IP relaxation toggle reads.
fn validate_outbound_url_with(url_str: &str, label: &str, ctx: OutboundUrlContext) -> Result<()> {
    let parsed = reqwest::Url::parse(url_str)
        .map_err(|_| AppError::Validation(format!("Invalid {}", label)))?;

    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(AppError::Validation(format!(
            "{} must use http or https",
            label
        )));
    }

    if parsed.host_str().is_none() {
        return Err(AppError::Validation(format!("{} must have a host", label)));
    }

    if let Some(reason) = is_blocked_url_in(&parsed, ctx) {
        record_block(label, &reason, ssrf_surface(ctx, label));
        return Err(block_reason_to_error(label, reason, ctx));
    }

    Ok(())
}

/// Map a [`BlockReason`] to the user-facing [`AppError::Validation`] with
/// the standard message wording. Shared by [`validate_outbound_url_with`]
/// and [`validate_outbound_ldap_url`] so the host/IP messages stay
/// identical across surfaces.
fn block_reason_to_error(label: &str, reason: BlockReason, ctx: OutboundUrlContext) -> AppError {
    match reason {
        BlockReason::Hostname(host) => {
            AppError::Validation(format!("{} host '{}' is not allowed", label, host))
        }
        BlockReason::Ip(ip) => AppError::Validation(blocked_ip_message(label, ip, ctx)),
        BlockReason::Unresolved(host, _) => {
            AppError::Validation(format!("{} host '{}' could not be resolved", label, host))
        }
    }
}

/// User-facing refusal for a blocked IP. When the address is one an
/// operator can admit (RFC1918, CGNAT, IPv6 unique-local) the message names
/// the setting that admits it, so an LDAP server, IdP or upstream on a
/// private network is a configuration step rather than a dead end (#4638).
/// Cloud-metadata, loopback, link-local and unspecified addresses can never
/// be admitted, so their refusal advertises nothing.
fn blocked_ip_message(label: &str, ip: std::net::IpAddr, ctx: OutboundUrlContext) -> String {
    let base = format!("{label} IP '{ip}' is not allowed (private/internal network)");
    // TrustedInternal refuses only the hard-blocked addresses.
    if is_blocked_ip_in(ip, OutboundUrlContext::TrustedInternal) {
        return base;
    }
    let toggle = match ctx {
        OutboundUrlContext::Webhook | OutboundUrlContext::SsoDiscovery => {
            format!(
                ", or set {}=true to allow every private address",
                ctx.env_var()
            )
        }
        OutboundUrlContext::Upstream | OutboundUrlContext::TrustedInternal => String::new(),
    };
    format!(
        "{base}. If this target is trusted, add it to AK_SSRF_ALLOW_PRIVATE_CIDRS \
         (comma-separated CIDRs or IPs, e.g. AK_SSRF_ALLOW_PRIVATE_CIDRS={ip}){toggle}. \
         Cloud metadata, loopback and link-local addresses stay blocked"
    )
}

/// Refusal for a resolved address in the upstream context (the LDAP
/// connectivity probe), worded like the write-time validator so the same
/// setting is named on both paths (#4638).
pub fn blocked_resolved_ip_error(label: &str, ip: std::net::IpAddr) -> AppError {
    AppError::Validation(blocked_ip_message(label, ip, OutboundUrlContext::Upstream))
}

/// Decide whether a parsed URL targets a blocked address. Used by the
/// redirect policy on the shared HTTP client. Uses the `Upstream`
/// context (i.e. honors `UPSTREAM_ALLOW_PRIVATE_IPS`) because the
/// redirect policy fires on every outbound HTTP, including upstream
/// proxy fetches. Webhook delivery and SSO/OIDC fetch paths use their
/// own clients (`webhook_client_builder` / `sso_client_builder`) whose
/// redirect policies consult [`is_blocked_url_webhook`] /
/// [`is_blocked_url_sso`], so those surfaces relax under their own env
/// vars without widening this one (issue #2380).
pub(crate) fn is_blocked_url(url: &reqwest::Url) -> Option<BlockReason> {
    is_blocked_url_in(url, OutboundUrlContext::Upstream)
}

/// [`is_blocked_url`] variant for the webhook-delivery redirect policy:
/// honors `WEBHOOK_ALLOW_PRIVATE_IPS` / `AK_SSRF_ALLOW_PRIVATE_CIDRS` on
/// every redirect hop while keeping the metadata / loopback / link-local
/// hard-blocks (issue #2380).
pub(crate) fn is_blocked_url_webhook(url: &reqwest::Url) -> Option<BlockReason> {
    is_blocked_url_in(url, OutboundUrlContext::Webhook)
}

/// [`is_blocked_url`] variant for the SSO/OIDC-fetch redirect policy:
/// honors `SSO_ALLOW_PRIVATE_IPS` / `AK_SSRF_ALLOW_PRIVATE_CIDRS` on every
/// redirect hop while keeping the metadata / loopback / link-local
/// hard-blocks (issue #2380).
pub(crate) fn is_blocked_url_sso(url: &reqwest::Url) -> Option<BlockReason> {
    is_blocked_url_in(url, OutboundUrlContext::SsoDiscovery)
}

/// [`is_blocked_url`] variant for the trusted internal-service redirect
/// policy. Permits private/CGNAT/ULA redirect targets (operator-configured
/// endpoints legitimately live on private networks) but keeps the
/// metadata / loopback / link-local hard-blocks so a redirect cannot pivot
/// an internal-service client onto a metadata endpoint (issue #2389).
pub(crate) fn is_blocked_url_internal(url: &reqwest::Url) -> Option<BlockReason> {
    is_blocked_url_in(url, OutboundUrlContext::TrustedInternal)
}

/// Context-aware variant of [`is_blocked_url`]. Returning `Some(_)`
/// means the request must not be issued for the given context.
fn is_blocked_url_in(url: &reqwest::Url, ctx: OutboundUrlContext) -> Option<BlockReason> {
    let host = url.host_str()?;
    is_blocked_host_str(host, ctx)
}

/// The part of a host check that needs no DNS: the `BLOCKED_HOSTS` names
/// and IP literals. Shared by the validation-time check
/// ([`is_blocked_host_str`]) and the environment-proxy destination check
/// (`services::env_proxy_guard`, #5459), which resolves asynchronously.
pub(crate) enum HostVerdict {
    /// Refused without a lookup.
    Blocked(BlockReason),
    /// An allowed IP literal: nothing to resolve.
    Allowed,
    /// A DNS name (lowercased, trailing dot removed) whose addresses decide.
    Resolve(String),
}

/// See [`HostVerdict`]. `host` may be a bracketed IPv6 literal (`[::1]`).
pub(crate) fn host_verdict(host: &str, ctx: OutboundUrlContext) -> HostVerdict {
    let host_lower = host.to_lowercase();
    // Strip a trailing dot so `localhost.` is treated like `localhost`.
    let host_normalized = host_lower.trim_end_matches('.');

    for blocked in BLOCKED_HOSTS {
        if host_normalized == *blocked || host_normalized.ends_with(&format!(".{}", blocked)) {
            return HostVerdict::Blocked(BlockReason::Hostname(host.to_string()));
        }
    }

    // host_str() returns brackets for IPv6 (e.g. "[::1]"), so strip them
    // before parsing as IpAddr.
    let bare_host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare_host.parse::<std::net::IpAddr>() {
        // An IP literal carries no DNS resolution step, so once the IP
        // itself is cleared there is nothing more to check.
        return match first_blocked_ip([ip], ctx) {
            Some(reason) => HostVerdict::Blocked(reason),
            None => HostVerdict::Allowed,
        };
    }
    HostVerdict::Resolve(host_normalized.to_string())
}

/// The first of `ips` the policy for `ctx` refuses, as a [`BlockReason`].
pub(crate) fn first_blocked_ip(
    ips: impl IntoIterator<Item = std::net::IpAddr>,
    ctx: OutboundUrlContext,
) -> Option<BlockReason> {
    ips.into_iter()
        .find(|ip| is_blocked_ip_in(*ip, ctx))
        .map(BlockReason::Ip)
}

/// Decide whether a host string (a DNS name or an IP literal, possibly
/// bracketed for IPv6 like `[::1]`) targets a blocked address for the
/// given context. Factored out of [`is_blocked_url_in`] so the
/// `BLOCKED_HOSTS` list, literal-IP rules, and hostname-resolution step
/// live in one place and are shared by [`validate_outbound_ldap_url`]
/// (which cannot reuse the http(s)-only [`validate_outbound_url`]).
fn is_blocked_host_str(host: &str, ctx: OutboundUrlContext) -> Option<BlockReason> {
    is_blocked_host_str_with(host, ctx, false)
}

/// [`is_blocked_host_str`], refusing a DNS name that does not resolve when
/// `fail_closed` (a destination that will be handed to a proxy, which
/// resolves it on its own, #5459).
fn is_blocked_host_str_with(
    host: &str,
    ctx: OutboundUrlContext,
    fail_closed: bool,
) -> Option<BlockReason> {
    let name = match host_verdict(host, ctx) {
        HostVerdict::Blocked(reason) => return Some(reason),
        HostVerdict::Allowed => return None,
        HostVerdict::Resolve(name) => name,
    };

    // The host is a DNS name, not an IP literal. The string-based checks
    // above (BLOCKED_HOSTS) only catch known service names, so an
    // arbitrary internal container/service name would otherwise sail
    // through and the server would issue the request. Resolve the
    // hostname and re-run the private/internal/loopback/link-local checks
    // against EVERY resolved address; reject if any one of them is
    // internal. `(host, 0)` performs a getaddrinfo lookup; the port is
    // irrelevant to the IP classification.
    //
    // Residual gap (see module docs): this resolves at validation time,
    // so a DNS-rebinding attacker who returns a public IP here and a
    // private IP at fetch time is not caught by this check alone. Pinning
    // the resolved address into the request (reqwest `resolve_to_addrs`)
    // is the follow-up that closes the TOCTOU window.
    use std::net::ToSocketAddrs;
    match (name.as_str(), 0u16).to_socket_addrs() {
        Ok(addrs) => {
            let ips: Vec<std::net::IpAddr> = addrs.map(|a| a.ip()).collect();
            if fail_closed && ips.is_empty() {
                return Some(BlockReason::Unresolved(
                    host.to_string(),
                    Some(UnresolvedCause::NoAddresses),
                ));
            }
            first_blocked_ip(ips, ctx)
        }
        Err(err) if fail_closed => Some(BlockReason::Unresolved(
            host.to_string(),
            Some(UnresolvedCause::ResolverError(err.to_string())),
        )),
        // A direct request resolves again at connect time, through the
        // SSRF resolver, so an unresolvable name fails there.
        Err(_) => None,
    }
}

/// [`is_blocked_url`] in any trust class, refusing a host name that does
/// not resolve: for a destination that is about to be handed to a proxy
/// (#5459).
pub(crate) fn is_blocked_url_fail_closed(
    url: &reqwest::Url,
    ctx: OutboundUrlContext,
) -> Option<BlockReason> {
    is_blocked_host_str_with(url.host_str()?, ctx, true)
}

/// Return true when an IP must not be contacted from server-side requests.
///
/// Covers:
/// - IPv4 loopback / RFC1918 private / link-local / unspecified / broadcast
/// - Specific cloud metadata IPs that fall outside RFC1918 (Oracle
///   `192.0.0.192`, Alibaba `100.100.100.200`)
/// - RFC 6598 carrier-grade NAT `100.64.0.0/10`, blocked by default and
///   relaxable through the same private-IP escape hatches as RFC1918
///   (allowlist / per-context toggle). Previously this required opting in
///   via `BLOCK_CGNAT_OUTBOUND=true`, which left a default-open SSRF hole
///   for CGNAT targets such as Tailscale tailnet IPs
/// - IPv6 loopback (`::1`), unspecified (`::`), link-local (`fe80::/10`),
///   unique-local (`fc00::/7`)
/// - IPv4-mapped IPv6 (`::ffff:0:0/96`) and the deprecated
///   IPv4-compatible IPv6 (`::a.b.c.d`) — both reduce to IPv4 rules so
///   `http://[::ffff:169.254.169.254]/` cannot bypass the IPv4 metadata
///   block. IPv6 own-properties (loopback, link-local, etc.) are
///   evaluated *first* so `::1` is correctly classified as IPv6 loopback
///   rather than IPv4 alias `0.0.0.1`.
///
/// Private-IP allowlist (issues #976, #1224, #1435): operators on
/// corporate networks with no public internet, or in-cluster test
/// fixtures that need to reach a mock upstream on a pod CIDR, may need
/// to point upstreams at internal mirrors. Three opt-in escape hatches:
///
/// - `UPSTREAM_ALLOW_PRIVATE_IPS=true` — allow all RFC1918 + IPv6
///   unique-local for the **upstream / remote-proxy** path.
/// - `WEBHOOK_ALLOW_PRIVATE_IPS=true` — same relaxation but for the
///   **webhook delivery** path. Split from the upstream toggle in
///   issue #1435 so a test cluster that enables one surface does not
///   silently relax the other.
/// - `AK_SSRF_ALLOW_PRIVATE_CIDRS=10.0.0.0/8,192.168.7.0/24` — more
///   precise: only the listed CIDRs are exempted, and this allowlist
///   applies to **every** context. Same metadata / loopback hard-blocks
///   apply. For the upstream context it wins over the blanket toggle if
///   both are set (allowlist is strictly more restrictive). For the webhook
///   and SSO contexts the two are additive: `WEBHOOK_ALLOW_PRIVATE_IPS` /
///   `SSO_ALLOW_PRIVATE_IPS` still admit every private address when a CIDR
///   list is also set (#4428, #4474), see [`private_ip_allowed_by`].
///   `UPSTREAM_PRIVATE_IP_ALLOWLIST` is accepted as a backward-compatible
///   alias; if both are set, `AK_SSRF_ALLOW_PRIVATE_CIDRS` takes
///   precedence.
///
/// Cloud metadata IPs (169.254.169.254, 192.0.0.192, 100.100.100.200)
/// and loopback / link-local / unspecified remain blocked under every
/// relaxation, since those are SSRF targets, not "internal mirrors".
///
/// Context-aware: selects which env var gates the private-IP allowlist.
fn is_blocked_ip_in(ip: std::net::IpAddr, ctx: OutboundUrlContext) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => is_blocked_ipv4(v4, ctx),
        std::net::IpAddr::V6(v6) => is_blocked_ipv6(v6, ctx),
    }
}

/// IPs that remain blocked even when the private-IP allowlist is on.
/// These are SSRF / metadata-server targets, not "internal mirrors".
/// Operators who genuinely need to reach loopback or link-local from
/// the server itself can run a local proxy on a non-loopback interface
/// and point upstreams at that.
fn is_hard_blocked_ipv4(v4: std::net::Ipv4Addr) -> bool {
    if v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_broadcast() {
        return true;
    }
    let octets = v4.octets();
    if CLOUD_METADATA_IPS.contains(&octets) {
        return true;
    }
    false
}

fn is_blocked_ipv4(v4: std::net::Ipv4Addr, ctx: OutboundUrlContext) -> bool {
    // Hard blocks first: metadata IPs and loopback are never unblocked
    // by the private-IP allowlist toggle.
    if is_hard_blocked_ipv4(v4) {
        return true;
    }
    if v4.is_private() {
        return !private_ip_allowed(std::net::IpAddr::V4(v4), ctx);
    }
    // RFC 6598 carrier-grade NAT (`100.64.0.0/10`). Treated like RFC1918:
    // blocked by default (closes the full-response SSRF where a webhook /
    // upstream / peer URL points at a CGNAT address such as a Tailscale
    // tailnet IP) but relaxable through the same operator escape hatches
    // (`AK_SSRF_ALLOW_PRIVATE_CIDRS`, the per-context blanket toggles) so
    // a deployment whose K8s pod CIDR or CGNAT-served network legitimately
    // lives here can opt the relevant CIDR back in.
    if is_cgnat_ipv4(v4) {
        return !private_ip_allowed(std::net::IpAddr::V4(v4), ctx);
    }
    false
}

/// True when `v4` is in the RFC 6598 carrier-grade NAT range
/// `100.64.0.0/10` (first octet 100, top two bits of the second octet
/// `0b01`).
fn is_cgnat_ipv4(v4: std::net::Ipv4Addr) -> bool {
    let octets = v4.octets();
    octets[0] == 100 && (octets[1] & CGNAT_SECOND_OCTET_MASK) == CGNAT_SECOND_OCTET_PREFIX
}

/// IPv6 cloud-metadata endpoints that must be unreachable in EVERY context,
/// including [`OutboundUrlContext::TrustedInternal`].
///
/// The IPv4 equivalents live in [`CLOUD_METADATA_IPS`] / [`is_hard_blocked_ipv4`].
/// The IPv6 case needs its own hard block because AWS's IMDS IPv6 address sits
/// inside the unique-local range `fc00::/7`, which `TrustedInternal` permits
/// unconditionally (it is the IPv6 equivalent of RFC1918, and internal services
/// legitimately live there). Without this, an operator-configured endpoint —
/// the scanner adapter (#2389) or a per-repository egress proxy (#2469) —
/// could be pointed at the metadata service over IPv6 even though the IPv4
/// form is refused.
const CLOUD_METADATA_IPS_V6: &[[u16; 8]] = &[
    // AWS EC2 IMDS over IPv6: fd00:ec2::254
    [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254],
];

/// True for an IPv6 address that is hard-blocked regardless of context or
/// operator allowlist (cloud metadata). Mirrors [`is_hard_blocked_ipv4`].
fn is_hard_blocked_ipv6(v6: std::net::Ipv6Addr) -> bool {
    CLOUD_METADATA_IPS_V6.contains(&v6.segments())
}

fn is_blocked_ipv6(v6: std::net::Ipv6Addr, ctx: OutboundUrlContext) -> bool {
    // Evaluate IPv6 own properties first so `::1` is caught as IPv6
    // loopback before the IPv4-alias fallthrough re-interprets it.
    if v6.is_loopback() || v6.is_unspecified() {
        return true;
    }
    if is_hard_blocked_ipv6(v6) {
        return true;
    }
    let segs = v6.segments();
    if segs[0] & IPV6_LINK_LOCAL_MASK == IPV6_LINK_LOCAL_PREFIX {
        return true;
    }
    if segs[0] & IPV6_UNIQUE_LOCAL_MASK == IPV6_UNIQUE_LOCAL_PREFIX {
        // Unique-local (fc00::/7) is the IPv6 equivalent of RFC1918.
        // Honor the same allowlist as IPv4 private addresses.
        return !private_ip_allowed(std::net::IpAddr::V6(v6), ctx);
    }
    // The NAT64 well-known prefix `64:ff9b::/96` (RFC 6052) embeds an IPv4
    // address in its last 32 bits, which a NAT64 gateway translates to: it
    // obeys the IPv4 rules. The local-use prefix `64:ff9b:1::/48` (RFC 8215)
    // carries site-chosen translations, so it is treated as private.
    if segs[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        let [.., hi, lo] = segs;
        let v4 = std::net::Ipv4Addr::from(((hi as u32) << 16) | lo as u32);
        return is_blocked_ipv4(v4, ctx);
    }
    if segs[..3] == [0x64, 0xff9b, 1] {
        return !private_ip_allowed(std::net::IpAddr::V6(v6), ctx);
    }
    // IPv4-mapped (::ffff:a.b.c.d) and IPv4-compatible (::a.b.c.d)
    // forms must obey the IPv4 rules so attackers cannot bypass them
    // by writing the v4 address inside a v6 literal.
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(v4, ctx);
    }
    if let Some(v4) = v6.to_ipv4() {
        return is_blocked_ipv4(v4, ctx);
    }
    false
}

/// Whether the operator has opted the given private IP into the
/// allowlist for the given context. Returns false (i.e. block) by
/// default. Order:
///
/// The environment is read here and the decision itself is
/// [`private_ip_allowed_by`], which documents the precedence.
///
/// Metadata IPs and loopback are checked separately and are never
/// reachable through this path (see `is_hard_blocked_ipv4`).
fn private_ip_allowed(ip: std::net::IpAddr, ctx: OutboundUrlContext) -> bool {
    // Operator-configured, trusted internal-service endpoints permit
    // RFC1918 / CGNAT / IPv6 unique-local addresses unconditionally — the URL
    // is server config, not attacker/user input (issue #2389). This
    // short-circuits BEFORE any env var is read, so TrustedInternal (which has
    // no env var) never reaches `allow_private_ips_enabled`. The metadata /
    // loopback / link-local hard-blocks are enforced earlier in
    // `is_hard_blocked_ipv4` / `is_blocked_ipv6` and are NOT reachable here.
    if matches!(ctx, OutboundUrlContext::TrustedInternal) {
        return true;
    }
    private_ip_allowed_by(
        ip,
        ctx,
        private_cidr_allowlist_value().as_deref(),
        allow_private_ips_enabled(ctx),
    )
}

/// Pure precedence rule behind [`private_ip_allowed`], given the shared
/// CIDR allowlist (`AK_SSRF_ALLOW_PRIVATE_CIDRS`, or its backward-compatible
/// alias `UPSTREAM_PRIVATE_IP_ALLOWLIST`; the canonical name wins when both
/// are set) and whether the context's blanket toggle is on:
///
/// * **Webhook (#4428) and SSO (#4474)**: the two knobs are ADDITIVE. An
///   address is allowed when the context's toggle (`WEBHOOK_ALLOW_PRIVATE_IPS`
///   / `SSO_ALLOW_PRIVATE_IPS`) is on, or when it lies in the shared CIDR
///   list. The CIDR list exists to narrow the attacker-influenceable upstream
///   surface; before these fixes configuring it for that purpose silently
///   switched off an explicit webhook or SSO toggle, so a private webhook
///   receiver or IdP outside the listed CIDRs was refused. Both surfaces take
///   admin-configured targets only (webhook create is admin-only, #2321 G4;
///   the IdP is server/admin configuration), so an explicit toggle is
///   honoured as written.
/// * **Upstream**: unchanged. A configured CIDR list is authoritative and
///   `UPSTREAM_ALLOW_PRIVATE_IPS` is ignored (the list is strictly more
///   restrictive, and upstream URLs are client-influenced); with no list the
///   toggle decides. The toggles stay split per surface (#1435 / #1891) so
///   relaxing one never relaxes another.
fn private_ip_allowed_by(
    ip: std::net::IpAddr,
    ctx: OutboundUrlContext,
    cidr_list: Option<&str>,
    toggle_enabled: bool,
) -> bool {
    if matches!(
        ctx,
        OutboundUrlContext::Webhook | OutboundUrlContext::SsoDiscovery
    ) {
        return toggle_enabled || cidr_list.is_some_and(|list| cidr_list_contains(list, ip));
    }
    match cidr_list {
        Some(list) => cidr_list_contains(list, ip),
        None => toggle_enabled,
    }
}

/// Read the configured private-CIDR allowlist, preferring the canonical
/// `AK_SSRF_ALLOW_PRIVATE_CIDRS` (issue #1224) over the older
/// `UPSTREAM_PRIVATE_IP_ALLOWLIST` (issue #976). Returns `None` when
/// neither is set, or when both are blank, so the caller can fall
/// through to the blanket toggle. Whitespace-only values are treated as
/// unset.
pub fn private_cidr_allowlist_value() -> Option<String> {
    for name in [
        "AK_SSRF_ALLOW_PRIVATE_CIDRS",
        "UPSTREAM_PRIVATE_IP_ALLOWLIST",
    ] {
        if let Ok(v) = std::env::var(name) {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

/// True when `UPSTREAM_ALLOW_PRIVATE_IPS` is set to a truthy value
/// (`1`, `true`, case-insensitive). Exposed at crate level so `main.rs`
/// can use the same parsing for the startup-log message and there is
/// only one place to update if the accepted vocabulary changes.
pub fn upstream_allow_private_ips_enabled() -> bool {
    allow_private_ips_enabled(OutboundUrlContext::Upstream)
}

/// True when `WEBHOOK_ALLOW_PRIVATE_IPS` is set to a truthy value.
/// Mirror of [`upstream_allow_private_ips_enabled`] for the webhook
/// surface (issue #1435).
pub fn webhook_allow_private_ips_enabled() -> bool {
    allow_private_ips_enabled(OutboundUrlContext::Webhook)
}

/// True when `SSO_ALLOW_PRIVATE_IPS` is set to a truthy value. Mirror of
/// [`upstream_allow_private_ips_enabled`] for the OIDC/SSO discovery
/// surface (issue #1891).
pub fn sso_allow_private_ips_enabled() -> bool {
    allow_private_ips_enabled(OutboundUrlContext::SsoDiscovery)
}

/// Context-aware truthy-env parse. Single source of truth for the
/// "allow private IPs" vocabulary so `1` / `true` / `TRUE` are
/// recognised identically by both surfaces.
fn allow_private_ips_enabled(ctx: OutboundUrlContext) -> bool {
    match std::env::var(ctx.env_var()) {
        Ok(v) => {
            let t = v.trim();
            t == "1" || t.eq_ignore_ascii_case("true")
        }
        Err(_) => false,
    }
}

/// Parse a comma-separated CIDR list and return true if `ip` lies in
/// any entry. Malformed entries are skipped with a warning so a typo
/// in one CIDR does not silently widen the allowlist. Both `10.0.0.0/8`
/// and a bare IP `10.1.2.3` are accepted (the latter as a /32 or /128).
fn cidr_list_contains(list: &str, ip: std::net::IpAddr) -> bool {
    for raw in list.split(',') {
        let entry = raw.trim();
        if entry.is_empty() {
            continue;
        }
        match cidr_contains(entry, ip) {
            Ok(true) => return true,
            Ok(false) => {}
            Err(reason) => {
                tracing::warn!(
                    target: "security",
                    cidr = entry,
                    reason = %reason,
                    "AK_SSRF_ALLOW_PRIVATE_CIDRS / UPSTREAM_PRIVATE_IP_ALLOWLIST entry ignored (malformed)"
                );
            }
        }
    }
    false
}

/// Check a single CIDR entry. Accepts `a.b.c.d/N`, `a.b.c.d`, IPv6
/// `xxxx::/N`, or `xxxx::`. Returns `Err` for malformed input so the
/// caller can log it rather than silently dropping the entry.
fn cidr_contains(entry: &str, ip: std::net::IpAddr) -> std::result::Result<bool, &'static str> {
    let (addr_str, prefix_str) = match entry.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (entry, None),
    };
    let net: std::net::IpAddr = addr_str.parse().map_err(|_| "invalid IP")?;
    // Bare-IP entries: match family and full address.
    let Some(prefix_str) = prefix_str else {
        return Ok(net == ip);
    };
    let prefix: u8 = prefix_str.parse().map_err(|_| "invalid prefix")?;
    // Reject the all-matches prefix in the allowlist. Accepting it would
    // silently widen the allowlist to every RFC1918 / ULA address, which
    // defeats the point of a narrower allowlist over the blanket toggle
    // and is almost always operator error (a copy-pasted 0.0.0.0/0 or
    // ::/0 from a different config). Operators who genuinely want every
    // private IP should set `UPSTREAM_ALLOW_PRIVATE_IPS=true` explicitly
    // instead of widening `AK_SSRF_ALLOW_PRIVATE_CIDRS`.
    if prefix == 0 {
        return Err("prefix 0 (all-IPs) is not permitted in the allowlist");
    }
    match (net, ip) {
        (std::net::IpAddr::V4(net4), std::net::IpAddr::V4(ip4)) => {
            if prefix > 32 {
                return Err("ipv4 prefix > 32");
            }
            Ok(ipv4_in_prefix(net4, ip4, prefix))
        }
        (std::net::IpAddr::V6(net6), std::net::IpAddr::V6(ip6)) => {
            if prefix > 128 {
                return Err("ipv6 prefix > 128");
            }
            Ok(ipv6_in_prefix(net6, ip6, prefix))
        }
        _ => Ok(false), // mixed family: never matches
    }
}

fn ipv4_in_prefix(net: std::net::Ipv4Addr, ip: std::net::Ipv4Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask: u32 = u32::MAX.checked_shl(32 - prefix as u32).unwrap_or(0);
    (u32::from(net) & mask) == (u32::from(ip) & mask)
}

fn ipv6_in_prefix(net: std::net::Ipv6Addr, ip: std::net::Ipv6Addr, prefix: u8) -> bool {
    if prefix == 0 {
        return true;
    }
    let mask: u128 = u128::MAX.checked_shl(128 - prefix as u32).unwrap_or(0);
    (u128::from(net) & mask) == (u128::from(ip) & mask)
}

/// The `surface` label of `ak_ssrf_blocks_total` for one validation (#4676):
/// the plugin and peer endpoints validate in the upstream trust class but are
/// separate attack surfaces, so they are told apart by their field label;
/// everything else is the trust class itself.
fn ssrf_surface(ctx: OutboundUrlContext, label: &str) -> &'static str {
    if label.starts_with("Plugin ") {
        "plugin"
    } else if label.starts_with("Peer ") {
        "peer"
    } else {
        ctx.ssrf_surface()
    }
}

/// Record an outbound URL that was rejected by SSRF validation, either
/// at handler entry (`validate_outbound_url`) or on a redirect hop
/// inside the shared HTTP client. `reason` is `"hostname"` or `"ip"`,
/// `label` identifies the calling site (e.g. `"Webhook URL"`,
/// `"Cargo upstream download URL"`, `"http-client redirect"`).
pub fn record_outbound_url_blocked(reason: &str, label: &str) {
    counter!(
        "ak_outbound_url_blocked_total",
        "reason" => reason.to_string(),
        "label" => label.to_string()
    )
    .increment(1);
}

/// Count one outbound URL refused by the SSRF guard (#4676), by the bounded
/// surface that asked: `upstream`, `webhook`, `sso`, `ldap`, `plugin`,
/// `peer`, `internal`. Recorded beside [`record_outbound_url_blocked`], whose
/// `label` is the caller's free-text field name; this one is the series to
/// alert on.
pub fn record_ssrf_block(surface: &'static str) {
    counter!("ak_ssrf_blocks_total", "surface" => surface).increment(1);
}

fn record_block(label: &str, reason: &BlockReason, surface: &'static str) {
    let detail = match reason {
        BlockReason::Hostname(host) | BlockReason::Unresolved(host, _) => host.clone(),
        BlockReason::Ip(ip) => ip.to_string(),
    };
    tracing::warn!(
        target: "security",
        label = label,
        reason = reason.metric_label(),
        target_address = %detail,
        "outbound URL blocked"
    );
    record_outbound_url_blocked(reason.metric_label(), label);
    record_ssrf_block(surface);
}

/// Tests that mutate the process-wide private-address settings
/// (`AK_SSRF_ALLOW_PRIVATE_CIDRS`, the per-context toggles) serialize on this
/// lock, wherever they live: `cargo test` runs tests in parallel threads, so
/// without it an env-mutating test can flip state under another test.
///
/// Take it through [`lock_outbound_policy_env`] (async) or
/// [`lock_outbound_policy_env_blocking`] (sync tests), never with a bare
/// `.lock()`: the mutex is not re-entrant, and a test that takes it twice in
/// one task (two `tdh::non_loopback_mock_server()` / `mock_upstream` calls
/// while the first guard is alive) used to wait on itself forever. That hung
/// a CI run for 23 hours (#5537). The helpers turn that into an immediate,
/// named panic, and bound every other wait.
#[cfg(test)]
static OUTBOUND_POLICY_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Who holds [`OUTBOUND_POLICY_ENV_LOCK`], and from which call site.
///
/// The owner is the tokio task when there is one, else the thread: a
/// `#[tokio::test]` body runs in `block_on`, which is not a task, and a sync
/// test has no runtime at all. Keying spawned tasks by task id (not thread)
/// keeps two tasks that share a worker thread from reading as a re-entry.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum OutboundPolicyEnvOwner {
    Task(tokio::task::Id),
    Thread(std::thread::ThreadId),
}

#[cfg(test)]
impl OutboundPolicyEnvOwner {
    fn current() -> Self {
        match tokio::task::try_id() {
            Some(id) => Self::Task(id),
            None => Self::Thread(std::thread::current().id()),
        }
    }
}

#[cfg(test)]
static OUTBOUND_POLICY_ENV_HOLDER: std::sync::Mutex<
    Option<(OutboundPolicyEnvOwner, &'static str)>,
> = std::sync::Mutex::new(None);

/// How long a caller waits for another test to release the lock before
/// failing. A legitimate holder keeps it for one test (seconds); this is a
/// backstop for a cross-task deadlock the re-entry check cannot see, and is
/// shorter than nextest's per-test `terminate-after` so the panic, which
/// names the holder, is what the log shows.
#[cfg(test)]
pub(crate) const OUTBOUND_POLICY_ENV_LOCK_WAIT: std::time::Duration =
    std::time::Duration::from_secs(240);

/// A held [`OUTBOUND_POLICY_ENV_LOCK`]. Dropping it (including during a
/// panic unwind) releases the lock. `tokio::sync::Mutex` has no poisoning, so
/// a test that panics while holding it does not wedge the tests after it.
#[cfg(test)]
pub(crate) struct OutboundPolicyEnvLock {
    _guard: tokio::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl Drop for OutboundPolicyEnvLock {
    fn drop(&mut self) {
        // Runs before `_guard` is dropped, so the holder is cleared while the
        // lock is still held and a waiter never sees a stale holder.
        *holder_slot() = None;
    }
}

#[cfg(test)]
fn holder_slot() -> std::sync::MutexGuard<'static, Option<(OutboundPolicyEnvOwner, &'static str)>> {
    // A panic while the slot is held cannot leave it inconsistent (it is a
    // plain `Option` write), so recover from poisoning rather than cascade.
    OUTBOUND_POLICY_ENV_HOLDER
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Panic now if the caller already holds the lock: waiting would never end.
#[cfg(test)]
fn refuse_reentry(site: &'static str, me: OutboundPolicyEnvOwner) {
    // Copy out first: panicking with the slot locked would poison it.
    let held = *holder_slot();
    if let Some((owner, held_by)) = held {
        if owner == me {
            panic!(
                "OUTBOUND_POLICY_ENV_LOCK re-entered by `{site}`: this test already holds it \
                 (taken by `{held_by}`) and the lock is not re-entrant, so waiting would hang \
                 forever (#5537). Keep one guard per test: reuse the first mock server, or drop \
                 its guard before taking another."
            );
        }
    }
}

#[cfg(test)]
fn record_holder(
    site: &'static str,
    me: OutboundPolicyEnvOwner,
    guard: tokio::sync::MutexGuard<'static, ()>,
) -> OutboundPolicyEnvLock {
    *holder_slot() = Some((me, site));
    OutboundPolicyEnvLock { _guard: guard }
}

#[cfg(test)]
fn wait_expired(site: &'static str, waited: std::time::Duration) -> ! {
    let held_by = holder_slot().map_or("<unknown>", |(_, s)| s);
    panic!(
        "`{site}` waited {waited:?} for OUTBOUND_POLICY_ENV_LOCK and `{held_by}` did not free it: \
         a guard is being kept alive past its test, or two tasks of one test wait on each \
         other (#5537)."
    );
}

/// Take [`OUTBOUND_POLICY_ENV_LOCK`] from async code. `site` names the caller
/// in the panic a re-entry or an expired wait produces.
#[cfg(test)]
pub(crate) async fn lock_outbound_policy_env(site: &'static str) -> OutboundPolicyEnvLock {
    lock_outbound_policy_env_within(site, OUTBOUND_POLICY_ENV_LOCK_WAIT).await
}

/// [`lock_outbound_policy_env`] with an explicit wait bound (tests of the
/// bound itself use a short one).
#[cfg(test)]
pub(crate) async fn lock_outbound_policy_env_within(
    site: &'static str,
    wait: std::time::Duration,
) -> OutboundPolicyEnvLock {
    let me = OutboundPolicyEnvOwner::current();
    refuse_reentry(site, me);
    match tokio::time::timeout(wait, OUTBOUND_POLICY_ENV_LOCK.lock()).await {
        Ok(guard) => record_holder(site, me, guard),
        Err(_) => wait_expired(site, wait),
    }
}

/// Take [`OUTBOUND_POLICY_ENV_LOCK`] from a synchronous test (no runtime).
#[cfg(test)]
pub(crate) fn lock_outbound_policy_env_blocking(site: &'static str) -> OutboundPolicyEnvLock {
    lock_outbound_policy_env_blocking_within(site, OUTBOUND_POLICY_ENV_LOCK_WAIT)
}

#[cfg(test)]
pub(crate) fn lock_outbound_policy_env_blocking_within(
    site: &'static str,
    wait: std::time::Duration,
) -> OutboundPolicyEnvLock {
    let me = OutboundPolicyEnvOwner::current();
    refuse_reentry(site, me);
    let deadline = std::time::Instant::now() + wait;
    loop {
        if let Ok(guard) = OUTBOUND_POLICY_ENV_LOCK.try_lock() {
            return record_holder(site, me, guard);
        }
        if std::time::Instant::now() >= deadline {
            wait_expired(site, wait);
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: assert that `validate_outbound_url(url, ...)` rejects with
    /// an error whose message contains both `label_part` (proving the
    /// validator path that fired) and the URL's offending address.
    /// Pinning the message guards against silent regressions where a
    /// future change makes the URL fail for a different reason.
    fn assert_blocked(url: &str, label_part: &str) {
        let err =
            validate_outbound_url(url, "Test URL").expect_err(&format!("expected error for {url}"));
        let msg = err.to_string();
        assert!(
            msg.contains(label_part),
            "for {url}, expected error message to contain '{label_part}', got: {msg}"
        );
    }

    fn assert_blocked_ip(url: &str) {
        assert_blocked(url, "private/internal network");
    }

    fn assert_blocked_host(url: &str) {
        assert_blocked(url, "is not allowed");
    }

    // -----------------------------------------------------------------------
    // Valid URLs (negative baseline — these must still pass)
    // -----------------------------------------------------------------------

    #[test]
    fn test_allows_valid_https() {
        assert!(validate_outbound_url("https://example.com/api", "Test URL").is_ok());
    }

    #[test]
    fn test_allows_valid_http() {
        assert!(validate_outbound_url("http://registry.example.com:8080", "Test URL").is_ok());
    }

    #[test]
    fn test_allows_public_ip() {
        assert!(validate_outbound_url("https://93.184.216.34/api", "Test URL").is_ok());
    }

    #[test]
    fn test_allows_public_ipv6() {
        // Cloudflare DNS — verify the validator does not over-block IPv6.
        assert!(
            validate_outbound_url("https://[2606:4700:4700::1111]/dns-query", "Test URL").is_ok()
        );
    }

    // -----------------------------------------------------------------------
    // Scheme restrictions
    // -----------------------------------------------------------------------

    #[test]
    fn test_rejects_ftp_scheme() {
        assert!(validate_outbound_url("ftp://files.example.com", "Test URL").is_err());
    }

    #[test]
    fn test_rejects_file_scheme() {
        assert!(validate_outbound_url("file:///etc/passwd", "Test URL").is_err());
    }

    #[test]
    fn test_rejects_ssh_scheme() {
        assert!(validate_outbound_url("ssh://git@github.com/repo", "Test URL").is_err());
    }

    #[test]
    fn test_rejects_invalid_url() {
        assert!(validate_outbound_url("not a url", "Test URL").is_err());
    }

    // -----------------------------------------------------------------------
    // Private / internal IPs (assertion strength: pin the error message)
    // -----------------------------------------------------------------------

    #[test]
    fn test_rejects_loopback() {
        assert_blocked_ip("http://127.0.0.1:9090");
    }

    #[test]
    fn test_rejects_10_network() {
        // Takes the allowlist guard so a parallel test that sets
        // AK_SSRF_ALLOW_PRIVATE_CIDRS or UPSTREAM_PRIVATE_IP_ALLOWLIST
        // for an allowlist scenario does not race this baseline.
        let _g = AllowlistGuard::new();
        assert_blocked_ip("http://10.0.0.1/api");
    }

    #[test]
    fn test_rejects_172_16_network() {
        let _g = AllowlistGuard::new();
        assert_blocked_ip("http://172.16.0.1/api");
    }

    #[test]
    fn test_rejects_192_168_network() {
        let _g = AllowlistGuard::new();
        assert_blocked_ip("http://192.168.1.1/api");
    }

    #[test]
    fn test_rejects_link_local() {
        assert_blocked_ip("http://169.254.169.254/latest/meta-data");
    }

    #[test]
    fn test_rejects_zero_ip() {
        assert_blocked_ip("http://0.0.0.0/api");
    }

    #[test]
    fn test_rejects_ipv6_loopback() {
        assert_blocked_ip("http://[::1]:8080/api");
    }

    #[test]
    fn test_rejects_ipv6_unspecified() {
        assert_blocked_ip("http://[::]:8080/api");
    }

    // -----------------------------------------------------------------------
    // SSRF bypasses via IPv4-mapped / compatible IPv6 addresses.
    // Without explicit handling, `::ffff:169.254.169.254` parses as an
    // IPv6 address whose `is_loopback()` / `is_unspecified()` are false,
    // slipping past the private-IP check.
    // -----------------------------------------------------------------------

    #[test]
    fn test_rejects_ipv4_mapped_loopback() {
        assert_blocked_ip("http://[::ffff:127.0.0.1]/api");
    }

    #[test]
    fn test_rejects_ipv4_mapped_aws_metadata() {
        assert_blocked_ip("http://[::ffff:169.254.169.254]/latest/meta-data");
    }

    #[test]
    fn test_rejects_ipv4_mapped_private_10() {
        // Env-locked so allowlist-mutating tests don't race the baseline.
        let _g = AllowlistGuard::new();
        assert_blocked_ip("http://[::ffff:10.0.0.1]/api");
    }

    #[test]
    fn test_rejects_ipv4_compatible_aws_metadata() {
        // Deprecated IPv4-compatible IPv6 form (::a.b.c.d). Must also
        // reduce to the IPv4 ruleset.
        assert_blocked_ip("http://[::169.254.169.254]/latest/meta-data");
    }

    #[test]
    fn test_rejects_ipv6_link_local() {
        assert_blocked_ip("http://[fe80::1]/api");
    }

    #[test]
    fn test_rejects_ipv6_unique_local() {
        assert_blocked_ip("http://[fc00::1]/api");
        assert_blocked_ip("http://[fd12:3456:789a::1]/api");
    }

    // Range-boundary tests so an off-by-one in the mask logic gets caught.

    #[test]
    fn test_ipv6_link_local_top_of_range_blocked() {
        // febf:ffff:: is the last address of fe80::/10.
        assert_blocked_ip("http://[febf:ffff::1]/api");
    }

    #[test]
    fn test_ipv6_just_above_link_local_allowed() {
        // fec0:: is fec0::/10 (deprecated site-local). The PR does not
        // claim coverage; pin current behavior so a future widening is
        // an explicit decision.
        assert!(
            validate_outbound_url("http://[fec0::1]/api", "Test URL").is_ok(),
            "fec0::/10 (deprecated site-local) is currently NOT blocked"
        );
    }

    #[test]
    fn test_ipv6_unique_local_top_of_range_blocked() {
        // fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff is the last address of fc00::/7.
        assert_blocked_ip("http://[fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]/api");
    }

    #[test]
    fn test_ipv6_just_above_unique_local_allowed() {
        // fe00:: is just above fc00::/7 and just below fe80::/10.
        assert!(
            validate_outbound_url("http://[fe00::1]/api", "Test URL").is_ok(),
            "fe00::1 sits between unique-local and link-local; must not be over-blocked"
        );
    }

    #[test]
    fn test_rejects_oracle_cloud_metadata_ip() {
        assert_blocked_ip("http://192.0.0.192/opc/v2/instance");
    }

    #[test]
    fn test_oracle_cloud_metadata_neighbor_allowed() {
        assert!(
            validate_outbound_url("http://192.0.0.191/x", "Test URL").is_ok(),
            "192.0.0.191 must not be blocked; only the specific 192.0.0.192 is"
        );
    }

    #[test]
    fn test_rejects_alibaba_metadata_ip() {
        // Alibaba's specific metadata IP is blocked by default even when
        // the broader CGNAT block is disabled.
        assert_blocked_ip("http://100.100.100.200/latest/meta-data");
    }

    // -----------------------------------------------------------------------
    // RFC 6598 carrier-grade NAT `100.64.0.0/10`. Blocked by default (closes
    // the full-response SSRF where a webhook/upstream/peer URL targets a CGNAT
    // address such as a Tailscale tailnet IP) and relaxable through the same
    // private-IP escape hatches as RFC1918. Table-driven to keep boundary
    // coverage without duplicated boilerplate.
    // -----------------------------------------------------------------------

    #[test]
    fn test_cgnat_blocked_by_default() {
        let _g = AllowlistGuard::new();
        // In-range representatives (incl. the live finding's 100.109.36.117)
        // and the two range edges must be blocked with the private-network
        // message; the addresses just outside 100.64.0.0/10 must pass.
        let blocked = [
            "http://100.64.0.1/x",      // first usable in range
            "http://100.109.36.117/x",  // observed Tailscale tailnet IP
            "http://100.127.255.254/x", // near top of range
            "http://100.64.0.0/x",      // network address (range edge)
            "http://100.127.255.255/x", // last address of the range
        ];
        for url in blocked {
            assert_blocked_ip(url);
        }
        let allowed = [
            "http://100.63.255.255/x", // just below the range
            "http://100.128.0.1/x",    // just above the range
            "http://99.255.255.255/x", // different first octet, public
        ];
        for url in allowed {
            assert!(
                validate_outbound_url(url, "Test URL").is_ok(),
                "{url} sits outside 100.64.0.0/10 and must remain allowed"
            );
        }
    }

    #[test]
    fn test_cgnat_blocked_across_all_contexts() {
        // The shared validator feeds webhooks, upstream/peer fetches and SSO.
        // A CGNAT target must be rejected on every surface by default.
        let _g = AllowlistGuard::new();
        let url = "http://100.109.36.117:9999/canary";
        assert!(
            validate_outbound_url(url, "Upstream URL").is_err(),
            "CGNAT must be blocked on the upstream surface"
        );
        assert!(
            validate_outbound_webhook_url(url, "Webhook URL").is_err(),
            "CGNAT must be blocked on the webhook surface"
        );
        assert!(
            validate_outbound_sso_url("https://100.109.36.117/realms/x", "OIDC discovery URL")
                .is_err(),
            "CGNAT must be blocked on the SSO surface"
        );
    }

    #[test]
    fn test_cgnat_relaxed_by_named_cidr_allowlist() {
        // An operator whose K8s pod CIDR / CGNAT-served network lives in the
        // range can opt the specific CIDR back in via the named allowlist,
        // and it applies to both upstream and webhook contexts.
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "100.64.0.0/16");
        assert!(
            validate_outbound_url("http://100.64.1.5/x", "Upstream URL").is_ok(),
            "100.64.1.5 must be allowed when its CGNAT CIDR is allowlisted"
        );
        assert!(
            validate_outbound_webhook_url("http://100.64.1.5/hook", "Webhook URL").is_ok(),
            "named allowlist must relax CGNAT on the webhook surface too"
        );
        // A CGNAT address outside the allowlisted CIDR stays blocked.
        assert_blocked_ip("http://100.109.36.117/x");
    }

    #[test]
    fn test_cgnat_relaxed_by_blanket_toggle() {
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_outbound_url("http://100.64.0.1/x", "Upstream URL").is_ok(),
            "CGNAT must be allowed when UPSTREAM_ALLOW_PRIVATE_IPS=true"
        );
    }

    // -----------------------------------------------------------------------
    // TrustedInternal context (issue #2389): operator-configured internal
    // services may sit on private networks WITHOUT any allowlist env var, but
    // metadata / loopback / link-local must stay hard-blocked.
    // -----------------------------------------------------------------------

    #[test]
    fn test_trusted_internal_permits_private_without_env() {
        // No env var set: TrustedInternal must accept RFC1918 while the
        // Upstream context still rejects the very same address.
        let _g = AllowlistGuard::new();
        let rfc1918 = "10.0.0.5".parse::<std::net::IpAddr>().unwrap();
        assert!(
            !is_blocked_ip_in(rfc1918, OutboundUrlContext::TrustedInternal),
            "10.0.0.5 must be allowed for TrustedInternal with no env set"
        );
        assert!(
            is_blocked_ip_in(rfc1918, OutboundUrlContext::Upstream),
            "10.0.0.5 must stay blocked for Upstream with no env set"
        );
        // A CGNAT and a ULA representative are also operator-reachable.
        assert!(!is_blocked_ip_in(
            "100.64.0.1".parse().unwrap(),
            OutboundUrlContext::TrustedInternal
        ));
        assert!(!is_blocked_ip_in(
            "fc00::1".parse().unwrap(),
            OutboundUrlContext::TrustedInternal
        ));
    }

    #[test]
    fn test_trusted_internal_retains_hard_blocks() {
        // The metadata / loopback / link-local hard-blocks are NOT relaxed by
        // the trusted-internal exemption: is_blocked_resolved_ip_internal must
        // still reject each of them.
        let _g = AllowlistGuard::new();
        for ip in [
            "169.254.169.254", // cloud metadata (IPv4 link-local)
            "127.0.0.1",       // IPv4 loopback
            "::1",             // IPv6 loopback
            "fe80::1",         // IPv6 link-local
            "0.0.0.0",         // unspecified
        ] {
            let parsed = ip.parse::<std::net::IpAddr>().unwrap();
            assert!(
                is_blocked_resolved_ip_internal(parsed),
                "{ip} must stay hard-blocked even for the internal-service context"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Blocked hostnames
    // -----------------------------------------------------------------------

    #[test]
    fn test_rejects_localhost() {
        assert_blocked_host("http://localhost:8080/api");
    }

    #[test]
    fn test_rejects_hostname_resolving_to_internal() {
        // Regression: a hostname that is NOT in BLOCKED_HOSTS but
        // resolves (getaddrinfo) to an internal/loopback address must be
        // rejected. Before the resolution step was added, an arbitrary
        // internal container/service name sailed past the string checks
        // and the server issued the outbound request (SSRF).
        //
        // `localhost.localdomain` is the test vehicle: it is not a
        // BLOCKED_HOSTS entry (and does not match the `.localhost`
        // suffix), yet glibc resolves it to loopback. The assertion is
        // guarded so the test does not flake on resolver setups that
        // cannot resolve it — but where it does resolve to an internal
        // IP, blocking is mandatory.
        use std::net::ToSocketAddrs;
        let host = "localhost.localdomain";
        let resolves_internal = (host, 0u16)
            .to_socket_addrs()
            .map(|addrs| {
                addrs
                    .into_iter()
                    .any(|a| is_blocked_ip_in(a.ip(), OutboundUrlContext::Upstream))
            })
            .unwrap_or(false);
        if resolves_internal {
            assert_blocked_ip(&format!("http://{host}/api"));
        }
    }

    #[test]
    fn test_rejects_localhost_trailing_dot() {
        // FQDN trailing-dot form must not slip past the suffix match.
        assert_blocked_host("http://localhost./api");
    }

    #[test]
    fn test_rejects_gcp_metadata() {
        assert_blocked_host("http://metadata.google.internal/computeMetadata");
    }

    #[test]
    fn test_rejects_tencent_metadata() {
        assert_blocked_host("http://metadata.tencentyun.com/latest/meta-data");
    }

    #[test]
    fn test_rejects_oracle_metadata_hostname() {
        assert_blocked_host("http://metadata.oraclecloud.com/opc/v2/instance");
    }

    #[test]
    fn test_rejects_docker_backend() {
        assert_blocked_host("http://backend:8080/api");
    }

    #[test]
    fn test_rejects_docker_postgres() {
        assert_blocked_host("http://postgres:5432");
    }

    #[test]
    fn test_rejects_docker_redis() {
        assert_blocked_host("http://redis:6379");
    }

    // -----------------------------------------------------------------------
    // Non-blocked hostnames (K8s service names are allowed)
    // -----------------------------------------------------------------------

    #[test]
    fn test_allows_fqdn() {
        assert!(validate_outbound_url("https://registry.example.com", "Test URL").is_ok());
    }

    #[test]
    fn test_allows_k8s_service_name() {
        // A bare service name that is not in BLOCKED_HOSTS must pass the
        // string checks. The validator additionally resolves the name and
        // blocks it if it maps to an internal address, so this assertion is
        // guarded: on a host whose resolver happens to map `nexus` to a
        // blocked IP (e.g. a Tailscale/CGNAT 100.64.0.0/10 address), the
        // *block* is the correct behaviour, not a regression in this test.
        use std::net::ToSocketAddrs;
        let resolves_blocked = ("nexus", 0u16)
            .to_socket_addrs()
            .map(|addrs| {
                addrs
                    .into_iter()
                    .any(|a| is_blocked_ip_in(a.ip(), OutboundUrlContext::Upstream))
            })
            .unwrap_or(false);
        if !resolves_blocked {
            assert!(validate_outbound_url("http://nexus:8081/repository/pypi", "Test URL").is_ok());
        }
    }

    #[test]
    fn test_allows_k8s_fqdn_service() {
        assert!(
            validate_outbound_url("http://nexus.tools.svc.cluster.local:8081", "Test URL").is_ok()
        );
    }

    // -----------------------------------------------------------------------
    // Error message label
    // -----------------------------------------------------------------------

    #[test]
    fn test_label_appears_in_error_message() {
        let result = validate_outbound_url("ftp://example.com", "Remote instance URL");
        let err_msg = format!("{}", result.unwrap_err());
        assert!(err_msg.contains("Remote instance URL"));
    }

    // -----------------------------------------------------------------------
    // is_blocked_url contract — used by the redirect policy on
    // base_client_builder.
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_blocked_url_returns_ip_reason_for_metadata() {
        let url = reqwest::Url::parse("http://[::ffff:169.254.169.254]/").unwrap();
        let reason = is_blocked_url(&url).expect("must block IPv4-mapped AWS metadata");
        assert!(matches!(reason, BlockReason::Ip(_)));
        assert_eq!(reason.metric_label(), "ip");
    }

    #[test]
    fn test_is_blocked_url_returns_hostname_reason_for_localhost() {
        let url = reqwest::Url::parse("http://localhost/").unwrap();
        let reason = is_blocked_url(&url).expect("must block localhost");
        assert!(matches!(reason, BlockReason::Hostname(_)));
        assert_eq!(reason.metric_label(), "hostname");
    }

    #[test]
    fn test_is_blocked_url_passes_public_address() {
        let url = reqwest::Url::parse("https://crates.io/api/v1/crates/serde").unwrap();
        assert!(is_blocked_url(&url).is_none());
    }

    // -----------------------------------------------------------------------
    // Issue #976: opt-in private-IP allowlist for upstream URLs.
    // Tests serialize on OUTBOUND_POLICY_ENV_LOCK because they mutate env
    // vars. They are synchronous, so they take it with the blocking helper.
    // -----------------------------------------------------------------------

    /// Take the env lock and snapshot any allowlist-related vars so the
    /// test restores them on drop. Pattern matches `test_cgnat_block_when_opted_in`.
    struct AllowlistGuard {
        _lock: OutboundPolicyEnvLock,
        prev_allow: Option<String>,
        prev_webhook: Option<String>,
        prev_sso: Option<String>,
        prev_list: Option<String>,
        prev_ssrf: Option<String>,
    }

    impl AllowlistGuard {
        fn new() -> Self {
            let lock = lock_outbound_policy_env_blocking("validation::tests::AllowlistGuard");
            let g = Self {
                _lock: lock,
                prev_allow: std::env::var("UPSTREAM_ALLOW_PRIVATE_IPS").ok(),
                prev_webhook: std::env::var("WEBHOOK_ALLOW_PRIVATE_IPS").ok(),
                prev_sso: std::env::var("SSO_ALLOW_PRIVATE_IPS").ok(),
                prev_list: std::env::var("UPSTREAM_PRIVATE_IP_ALLOWLIST").ok(),
                prev_ssrf: std::env::var("AK_SSRF_ALLOW_PRIVATE_CIDRS").ok(),
            };
            std::env::remove_var("UPSTREAM_ALLOW_PRIVATE_IPS");
            std::env::remove_var("WEBHOOK_ALLOW_PRIVATE_IPS");
            std::env::remove_var("SSO_ALLOW_PRIVATE_IPS");
            std::env::remove_var("UPSTREAM_PRIVATE_IP_ALLOWLIST");
            std::env::remove_var("AK_SSRF_ALLOW_PRIVATE_CIDRS");
            g
        }
    }

    impl Drop for AllowlistGuard {
        fn drop(&mut self) {
            match &self.prev_allow {
                Some(v) => std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", v),
                None => std::env::remove_var("UPSTREAM_ALLOW_PRIVATE_IPS"),
            }
            match &self.prev_webhook {
                Some(v) => std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", v),
                None => std::env::remove_var("WEBHOOK_ALLOW_PRIVATE_IPS"),
            }
            match &self.prev_sso {
                Some(v) => std::env::set_var("SSO_ALLOW_PRIVATE_IPS", v),
                None => std::env::remove_var("SSO_ALLOW_PRIVATE_IPS"),
            }
            match &self.prev_list {
                Some(v) => std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", v),
                None => std::env::remove_var("UPSTREAM_PRIVATE_IP_ALLOWLIST"),
            }
            match &self.prev_ssrf {
                Some(v) => std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", v),
                None => std::env::remove_var("AK_SSRF_ALLOW_PRIVATE_CIDRS"),
            }
        }
    }

    #[test]
    fn test_allow_private_ips_toggle_unblocks_rfc1918() {
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_outbound_url("http://10.0.0.5/x", "Upstream URL").is_ok(),
            "10.0.0.5 must be allowed when UPSTREAM_ALLOW_PRIVATE_IPS=true"
        );
        assert!(
            validate_outbound_url("http://192.168.1.10/x", "Upstream URL").is_ok(),
            "192.168.1.10 must be allowed when UPSTREAM_ALLOW_PRIVATE_IPS=true"
        );
        assert!(
            validate_outbound_url("http://172.16.5.5/x", "Upstream URL").is_ok(),
            "172.16.5.5 must be allowed when UPSTREAM_ALLOW_PRIVATE_IPS=true"
        );
    }

    #[test]
    fn test_allow_private_ips_toggle_still_blocks_loopback() {
        // The point of allowing private IPs is internal mirrors. Loopback
        // is the server itself; opening it would re-introduce SSRF to
        // localhost services (admin endpoints, etc.).
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        assert_blocked_ip("http://127.0.0.1:9090");
        assert_blocked_ip("http://[::1]:8080/api");
    }

    #[test]
    fn test_allow_private_ips_toggle_still_blocks_metadata() {
        // AWS / Oracle / Alibaba metadata IPs are the canonical SSRF
        // target. They must NEVER be unblocked, even with the toggle.
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        assert_blocked_ip("http://169.254.169.254/latest/meta-data");
        assert_blocked_ip("http://192.0.0.192/opc/v2/instance");
        assert_blocked_ip("http://100.100.100.200/latest/meta-data");
        // IPv4-mapped IPv6 bypass must also stay closed.
        assert_blocked_ip("http://[::ffff:169.254.169.254]/latest/meta-data");
        // GCP IPv6 link-local metadata equivalent (fe80::a9fe:a9fe). The
        // IPv6 link-local branch catches the whole fe80::/10, so this is
        // already blocked, but pin the behaviour so a refactor cannot
        // accidentally route this through the ULA allowlist branch.
        assert_blocked_ip("http://[fe80::a9fe:a9fe]/latest/meta-data");
    }

    #[test]
    fn test_allow_private_ips_still_blocks_link_local() {
        // 169.254.0.0/16 is link-local. Even with private IPs allowed,
        // link-local must stay blocked because it overlaps the AWS
        // metadata IP and is rarely a legitimate mirror target.
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        assert_blocked_ip("http://169.254.5.5/x");
    }

    #[test]
    fn test_allow_private_ips_off_by_default() {
        // Issue #976 reporter's exact case: 10.0.0.0 with no env vars
        // set must still be rejected (default-deny).
        let _g = AllowlistGuard::new();
        assert_blocked_ip("http://10.0.0.0/x");
    }

    #[test]
    fn test_allow_private_ips_unknown_value_treated_as_off() {
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "maybe");
        assert_blocked_ip("http://10.0.0.5/x");
    }

    #[test]
    fn test_allow_private_ipv6_unique_local() {
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_outbound_url("http://[fc00::1]/x", "Upstream URL").is_ok(),
            "fc00::1 (ULA) must be allowed when UPSTREAM_ALLOW_PRIVATE_IPS=true"
        );
    }

    #[test]
    fn test_cidr_allowlist_exact_match() {
        // Single explicit /32 host: only that one address is exempted.
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", "192.168.7.10/32");
        assert!(validate_outbound_url("http://192.168.7.10/x", "Upstream URL").is_ok());
        assert_blocked_ip("http://192.168.7.11/x");
        assert_blocked_ip("http://10.0.0.1/x");
    }

    #[test]
    fn test_cidr_allowlist_subnet_match() {
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", "10.0.0.0/8");
        assert!(validate_outbound_url("http://10.0.0.1/x", "Upstream URL").is_ok());
        assert!(validate_outbound_url("http://10.255.255.254/x", "Upstream URL").is_ok());
        // Outside the allowlist subnet but still RFC1918 — still blocked.
        assert_blocked_ip("http://192.168.1.1/x");
    }

    #[test]
    fn test_cidr_allowlist_takes_precedence_over_blanket_toggle() {
        // If both are set, the allowlist wins because it is strictly
        // narrower. This must hold so an operator who tightens from
        // "all private" to "just these CIDRs" actually sees the change.
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", "10.50.0.0/16");
        assert!(validate_outbound_url("http://10.50.1.2/x", "Upstream URL").is_ok());
        // 192.168.x is private but NOT in the allowlist. The narrower
        // list must win over the blanket toggle.
        assert_blocked_ip("http://192.168.1.1/x");
    }

    #[test]
    fn test_cidr_allowlist_still_blocks_metadata_ip_in_range() {
        // 169.254.169.254 is link-local. Even if an operator
        // accidentally adds 169.254.0.0/16 to the allowlist, the
        // metadata IP must NOT be reachable (it is hard-blocked, not
        // gated through the allowlist).
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", "169.254.0.0/16");
        assert_blocked_ip("http://169.254.169.254/latest/meta-data");
    }

    #[test]
    fn test_cidr_allowlist_malformed_entries_ignored() {
        // A typo in one entry must not silently widen the allowlist nor
        // crash. The good entry still works; the bad one is skipped.
        let _g = AllowlistGuard::new();
        std::env::set_var(
            "UPSTREAM_PRIVATE_IP_ALLOWLIST",
            "not-an-ip, 10.0.0.0/77, 192.168.7.0/24",
        );
        assert!(validate_outbound_url("http://192.168.7.5/x", "Upstream URL").is_ok());
        assert_blocked_ip("http://10.0.0.1/x");
    }

    #[test]
    fn test_cidr_allowlist_empty_string_treated_as_unset() {
        // An empty / whitespace-only allowlist must not be confused for
        // "block everything"; it should fall through to the blanket
        // toggle (or default-deny if that's also off).
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", "   ");
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        assert!(validate_outbound_url("http://10.0.0.5/x", "Upstream URL").is_ok());
    }

    #[test]
    fn test_cidr_allowlist_ipv6_subnet() {
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", "fd00::/8");
        assert!(validate_outbound_url("http://[fd12::1]/x", "Upstream URL").is_ok());
        // fc00::1 is in fc00::/7 but NOT in fd00::/8 (the second hex
        // nibble differs). Must still be blocked.
        assert_blocked_ip("http://[fc00::1]/x");
    }

    #[test]
    fn test_cidr_allowlist_bare_ip_entry() {
        // Bare-IP entries (no /N) act like /32 (IPv4) or /128 (IPv6).
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", "10.0.0.1");
        assert!(validate_outbound_url("http://10.0.0.1/x", "Upstream URL").is_ok());
        assert_blocked_ip("http://10.0.0.2/x");
    }

    // -----------------------------------------------------------------------
    // CIDR helper unit tests (cidr_contains, prefix-math edge cases).
    // -----------------------------------------------------------------------

    #[test]
    fn test_cidr_contains_prefix_zero_rejected() {
        // The allowlist must not accept a /0 entry. Accepting it would
        // silently widen the allowlist to every RFC1918 / ULA address.
        // Operators who genuinely want every private IP should use
        // UPSTREAM_ALLOW_PRIVATE_IPS=true explicitly.
        assert!(cidr_contains("0.0.0.0/0", "1.2.3.4".parse().unwrap()).is_err());
        assert!(cidr_contains("::/0", "2606:4700::1".parse().unwrap()).is_err());
    }

    #[test]
    fn test_cidr_allowlist_prefix_zero_does_not_widen_to_rfc1918() {
        // End-to-end: an operator who pastes 0.0.0.0/0 into the allowlist
        // must not accidentally exempt every RFC1918 address. The bad
        // entry is logged + skipped, and the IP remains blocked unless
        // matched by some other (well-formed) entry or by the blanket
        // UPSTREAM_ALLOW_PRIVATE_IPS toggle.
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", "0.0.0.0/0");
        assert_blocked_ip("http://10.0.0.5/x");
        assert_blocked_ip("http://192.168.1.1/x");
    }

    #[test]
    fn test_cidr_contains_mixed_family_never_matches() {
        // An IPv4 entry must not match an IPv6 query and vice versa,
        // otherwise an operator listing 10.0.0.0/8 would also exempt
        // ::ffff:10.0.0.1 — already covered separately, but pinning
        // the helper contract guards against accidental fix-by-removal.
        assert!(!cidr_contains("10.0.0.0/8", "::1".parse().unwrap()).unwrap());
        assert!(!cidr_contains("fc00::/7", "10.0.0.1".parse().unwrap()).unwrap());
    }

    #[test]
    fn test_cidr_contains_invalid_prefix_returns_error() {
        assert!(cidr_contains("10.0.0.0/40", "10.0.0.1".parse().unwrap()).is_err());
        assert!(cidr_contains("fc00::/200", "fc00::1".parse().unwrap()).is_err());
    }

    // -----------------------------------------------------------------------
    // Issue #1224: AK_SSRF_ALLOW_PRIVATE_CIDRS is the canonical name for
    // the comma-separated private-CIDR allowlist. UPSTREAM_PRIVATE_IP_ALLOWLIST
    // remains accepted as a backward-compatible alias.
    // -----------------------------------------------------------------------

    #[test]
    fn test_ssrf_allow_private_cidrs_default_blocks_private() {
        // Default behaviour with neither env var set: every RFC1918
        // address is still blocked. This pins the production posture
        // so a refactor cannot silently flip the default to "allow".
        let _g = AllowlistGuard::new();
        assert_blocked_ip("http://10.244.0.103:45293/upstream");
        assert_blocked_ip("http://192.168.1.1/x");
        assert_blocked_ip("http://172.16.0.1/x");
    }

    #[test]
    fn test_ssrf_allow_private_cidrs_unblocks_listed_pod_cidr() {
        // Issue #1224's exact in-cluster mock-upstream scenario: pod
        // CIDR is 10.244.0.0/16 and the test fixture lives on a pod IP
        // inside that range. With AK_SSRF_ALLOW_PRIVATE_CIDRS set to
        // that CIDR, the validator must let the upstream URL through.
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "10.244.0.0/16");
        assert!(
            validate_outbound_url("http://10.244.0.103:45293/upstream", "Upstream URL").is_ok(),
            "10.244.0.103 must be allowed when AK_SSRF_ALLOW_PRIVATE_CIDRS=10.244.0.0/16"
        );
        // Outside the allowlist subnet but still RFC1918 — stays blocked.
        assert_blocked_ip("http://192.168.1.1/x");
        // Outside the listed pod CIDR but still in 10.0.0.0/8 — stays blocked.
        assert_blocked_ip("http://10.0.0.1/x");
    }

    #[test]
    fn test_ssrf_allow_private_cidrs_still_blocks_metadata() {
        // Hard-blocked metadata IPs must not become reachable even if
        // an operator lists a containing CIDR. Defense-in-depth: the
        // metadata IP check fires before the allowlist is consulted.
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "169.254.0.0/16");
        assert_blocked_ip("http://169.254.169.254/latest/meta-data");
        // Oracle metadata IP, even if 192.0.0.0/24 is allowlisted.
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "192.0.0.0/24");
        assert_blocked_ip("http://192.0.0.192/opc/v2/instance");
        // Alibaba metadata IP, even if the containing CGNAT block is allowlisted.
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "100.100.100.0/24");
        assert_blocked_ip("http://100.100.100.200/latest/meta-data");
    }

    #[test]
    fn test_ssrf_allow_private_cidrs_still_blocks_loopback() {
        // Loopback is the AK process itself. Even with the allowlist
        // covering 127.0.0.0/8, this must stay blocked because it would
        // reintroduce SSRF to localhost admin endpoints.
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "127.0.0.0/8");
        assert_blocked_ip("http://127.0.0.1:9090");
    }

    #[test]
    fn test_ssrf_allow_private_cidrs_malformed_entries_skipped() {
        // A typo in one entry must not silently widen the allowlist nor
        // crash. The good entry still works; the bad one is logged + skipped.
        let _g = AllowlistGuard::new();
        std::env::set_var(
            "AK_SSRF_ALLOW_PRIVATE_CIDRS",
            "not-an-ip, 10.0.0.0/77, 10.244.0.0/16",
        );
        assert!(
            validate_outbound_url("http://10.244.0.5/x", "Upstream URL").is_ok(),
            "10.244.0.5 must be allowed (good entry survives malformed peers)"
        );
        assert_blocked_ip("http://10.0.0.1/x");
    }

    #[test]
    fn test_ssrf_allow_private_cidrs_empty_falls_through() {
        // Empty / whitespace-only is treated as unset so it falls
        // through to the blanket toggle rather than collapsing to
        // "block all private".
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "   ");
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_outbound_url("http://10.0.0.5/x", "Upstream URL").is_ok(),
            "blanket toggle must take over when AK_SSRF_ALLOW_PRIVATE_CIDRS is blank"
        );
    }

    #[test]
    fn test_ssrf_allow_private_cidrs_ipv6_subnet() {
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "fd00::/8");
        assert!(validate_outbound_url("http://[fd12::1]/x", "Upstream URL").is_ok());
        assert_blocked_ip("http://[fc00::1]/x");
    }

    #[test]
    fn test_ssrf_allow_private_cidrs_takes_precedence_over_alias() {
        // Both AK_SSRF_ALLOW_PRIVATE_CIDRS (new canonical) and
        // UPSTREAM_PRIVATE_IP_ALLOWLIST (legacy alias) are set. The new
        // name MUST win so an operator who migrates to the canonical
        // name without removing the old one gets the new behaviour.
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "10.244.0.0/16");
        std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", "192.168.99.0/24");
        // In the canonical (new) list, NOT in the legacy alias.
        assert!(
            validate_outbound_url("http://10.244.0.7/x", "Upstream URL").is_ok(),
            "10.244.0.7 must be allowed via AK_SSRF_ALLOW_PRIVATE_CIDRS"
        );
        // In the legacy alias only. The new name wins so this stays blocked.
        assert_blocked_ip("http://192.168.99.1/x");
    }

    #[test]
    fn test_legacy_alias_still_honored_when_new_var_unset() {
        // Backward compatibility: operators who already set the old
        // UPSTREAM_PRIVATE_IP_ALLOWLIST must not have to migrate
        // immediately. With only the alias set, it still takes effect.
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", "10.0.0.0/8");
        assert!(validate_outbound_url("http://10.5.6.7/x", "Upstream URL").is_ok());
        assert_blocked_ip("http://192.168.1.1/x");
    }

    #[test]
    fn test_private_cidr_allowlist_value_helper() {
        // Direct contract test for the helper main.rs uses to format
        // the boot-time warning. The new name takes precedence; empty
        // / whitespace values fall through; both unset -> None.
        let _g = AllowlistGuard::new();
        assert!(private_cidr_allowlist_value().is_none());

        std::env::set_var("UPSTREAM_PRIVATE_IP_ALLOWLIST", "10.0.0.0/8");
        assert_eq!(
            private_cidr_allowlist_value().as_deref(),
            Some("10.0.0.0/8"),
            "legacy alias picked up when new name is unset"
        );

        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "10.244.0.0/16");
        assert_eq!(
            private_cidr_allowlist_value().as_deref(),
            Some("10.244.0.0/16"),
            "new canonical name wins over legacy alias"
        );

        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "   ");
        assert_eq!(
            private_cidr_allowlist_value().as_deref(),
            Some("10.0.0.0/8"),
            "blank new value falls through to legacy alias"
        );
    }

    // -----------------------------------------------------------------------
    // Issue #1435: env-var split between upstream and webhook private-IP
    // relaxation. Relaxing one surface must not silently relax the other.
    // -----------------------------------------------------------------------

    #[test]
    fn test_webhook_validator_ignores_upstream_env_var() {
        // The webhook validator must NOT honor UPSTREAM_ALLOW_PRIVATE_IPS.
        // This is the security regression: the test cluster previously set
        // UPSTREAM_ALLOW_PRIVATE_IPS=1 to allow webhook tests, which also
        // defeated the SSRF guard for remote-proxy upstream URLs. After the
        // split, only WEBHOOK_ALLOW_PRIVATE_IPS relaxes the webhook path.
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        let result = validate_outbound_webhook_url("http://10.0.0.1/hook", "Webhook URL");
        assert!(
            result.is_err(),
            "webhook validator must reject 10.0.0.1 when only UPSTREAM_ALLOW_PRIVATE_IPS is set"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("private/internal network"),
            "expected IP-block rejection, got: {msg}"
        );
    }

    #[test]
    fn test_upstream_validator_ignores_webhook_env_var() {
        // Inverse of the above: setting WEBHOOK_ALLOW_PRIVATE_IPS must
        // NOT relax the upstream / remote-proxy validator.
        let _g = AllowlistGuard::new();
        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "true");
        let result = validate_outbound_url("http://10.0.0.1/upstream", "Upstream URL");
        assert!(
            result.is_err(),
            "upstream validator must reject 10.0.0.1 when only WEBHOOK_ALLOW_PRIVATE_IPS is set"
        );
    }

    #[test]
    fn test_webhook_validator_accepts_rfc1918_when_webhook_env_set() {
        // Positive case: the new webhook env var actually relaxes the
        // webhook surface so the test cluster's mock receiver remains
        // reachable after the rename.
        let _g = AllowlistGuard::new();
        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_outbound_webhook_url("http://10.0.0.1/hook", "Webhook URL").is_ok(),
            "10.0.0.1 must be allowed for webhook URLs when WEBHOOK_ALLOW_PRIVATE_IPS=true"
        );
        assert!(
            validate_outbound_webhook_url("http://192.168.7.5/hook", "Webhook URL").is_ok(),
            "192.168.7.5 must be allowed for webhook URLs when WEBHOOK_ALLOW_PRIVATE_IPS=true"
        );
    }

    #[test]
    fn test_webhook_validator_still_blocks_loopback_with_webhook_env() {
        // Loopback is the AK process itself. WEBHOOK_ALLOW_PRIVATE_IPS
        // must NEVER unblock 127.0.0.1 or ::1, since that would let a
        // webhook reach admin endpoints colocated on the same host.
        let _g = AllowlistGuard::new();
        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_outbound_webhook_url("http://127.0.0.1:9090/hook", "Webhook URL").is_err(),
            "127.0.0.1 must stay blocked even with WEBHOOK_ALLOW_PRIVATE_IPS=true"
        );
        assert!(
            validate_outbound_webhook_url("http://[::1]:8080/hook", "Webhook URL").is_err(),
            "::1 must stay blocked even with WEBHOOK_ALLOW_PRIVATE_IPS=true"
        );
    }

    #[test]
    fn test_webhook_validator_still_blocks_metadata_with_webhook_env() {
        // Cloud metadata IPs are the canonical SSRF target. They must
        // NEVER be reachable through the webhook surface, regardless of
        // env-var relaxation.
        let _g = AllowlistGuard::new();
        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "true");
        assert!(validate_outbound_webhook_url(
            "http://169.254.169.254/latest/meta-data",
            "Webhook URL"
        )
        .is_err());
        assert!(
            validate_outbound_webhook_url("http://192.0.0.192/opc/v2/instance", "Webhook URL")
                .is_err()
        );
        assert!(validate_outbound_webhook_url(
            "http://100.100.100.200/latest/meta-data",
            "Webhook URL"
        )
        .is_err());
    }

    #[test]
    fn test_named_cidr_allowlist_applies_to_both_contexts() {
        // AK_SSRF_ALLOW_PRIVATE_CIDRS is a positive allowlist that
        // operators curate explicitly. It applies to BOTH contexts.
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "10.244.0.0/16");
        assert!(
            validate_outbound_webhook_url("http://10.244.0.5/hook", "Webhook URL").is_ok(),
            "named allowlist must apply to webhook context"
        );
        assert!(
            validate_outbound_url("http://10.244.0.5/upstream", "Upstream URL").is_ok(),
            "named allowlist must apply to upstream context"
        );
        // Outside the allowlist: both contexts still block.
        assert!(validate_outbound_webhook_url("http://10.0.0.1/hook", "Webhook URL").is_err());
        assert!(validate_outbound_url("http://10.0.0.1/upstream", "Upstream URL").is_err());
    }

    /// #4428: the precedence rule itself, without the environment. For the
    /// webhook context the blanket toggle and the shared CIDR list are
    /// additive; for upstream and SSO a configured list stays authoritative.
    #[test]
    fn test_private_ip_allowed_by_precedence_per_context() {
        let inside: std::net::IpAddr = "10.244.0.5".parse().unwrap();
        let outside: std::net::IpAddr = "10.0.0.1".parse().unwrap();
        let list = Some("10.244.0.0/16");
        // Webhook (#4428) and SSO (#4474): toggle on admits everything
        // private, list or no list; toggle off falls back to the list.
        for ctx in [
            OutboundUrlContext::Webhook,
            OutboundUrlContext::SsoDiscovery,
        ] {
            assert!(private_ip_allowed_by(outside, ctx, list, true), "{ctx:?}");
            assert!(private_ip_allowed_by(inside, ctx, list, true), "{ctx:?}");
            assert!(private_ip_allowed_by(outside, ctx, None, true), "{ctx:?}");
            assert!(private_ip_allowed_by(inside, ctx, list, false), "{ctx:?}");
            assert!(!private_ip_allowed_by(outside, ctx, list, false), "{ctx:?}");
            assert!(!private_ip_allowed_by(outside, ctx, None, false), "{ctx:?}");
        }
        // Upstream: the list wins over the toggle.
        let up = OutboundUrlContext::Upstream;
        assert!(!private_ip_allowed_by(outside, up, list, true));
        assert!(private_ip_allowed_by(inside, up, list, true));
        assert!(private_ip_allowed_by(inside, up, list, false));
        assert!(private_ip_allowed_by(outside, up, None, true));
        assert!(!private_ip_allowed_by(outside, up, None, false));
    }

    /// End to end through the environment for a context whose toggle is
    /// additive to `AK_SSRF_ALLOW_PRIVATE_CIDRS`: with the list set, the
    /// context's `toggle` must still admit a private target OUTSIDE the
    /// listed CIDRs, in whichever order the two were configured, at both
    /// validation and connect time, while metadata stays blocked and the
    /// upstream validator keeps the list authoritative.
    fn assert_toggle_additive_to_cidr_list(
        toggle: &str,
        validate: fn(&str, &str) -> Result<()>,
        connect_blocked: fn(std::net::IpAddr) -> bool,
    ) {
        let list = ("AK_SSRF_ALLOW_PRIVATE_CIDRS", "10.244.0.0/16");
        for order in [[list, (toggle, "true")], [(toggle, "true"), list]] {
            let _g = AllowlistGuard::new();
            for (k, v) in order {
                std::env::set_var(k, v);
            }
            assert!(
                validate("http://10.0.0.1/x", "Target URL").is_ok(),
                "{toggle} must admit a target outside the CIDR list ({order:?})"
            );
            assert!(
                validate("http://10.244.0.5/x", "Target URL").is_ok(),
                "a target inside the CIDR list stays allowed ({order:?})"
            );
            assert!(
                !connect_blocked("10.0.0.1".parse().unwrap()),
                "the connect-time check must agree with validation ({order:?})"
            );
            assert!(
                validate("http://169.254.169.254/x", "Target URL").is_err(),
                "metadata stays hard-blocked ({order:?})"
            );
            assert!(
                validate_outbound_url("http://10.0.0.1/upstream", "Upstream URL").is_err(),
                "upstream keeps the CIDR list authoritative ({order:?})"
            );
        }
    }

    /// #4428: `WEBHOOK_ALLOW_PRIVATE_IPS` is additive to the CIDR list.
    #[test]
    fn test_webhook_toggle_is_additive_to_named_cidr_allowlist() {
        assert_toggle_additive_to_cidr_list(
            "WEBHOOK_ALLOW_PRIVATE_IPS",
            validate_outbound_webhook_url,
            is_blocked_resolved_ip_webhook,
        );
    }

    /// #4474: `SSO_ALLOW_PRIVATE_IPS` is additive to the CIDR list, and it
    /// still does not relax the webhook surface.
    #[test]
    fn test_sso_toggle_is_additive_to_named_cidr_allowlist() {
        assert_toggle_additive_to_cidr_list(
            "SSO_ALLOW_PRIVATE_IPS",
            validate_outbound_sso_url,
            is_blocked_resolved_ip_sso,
        );
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "10.244.0.0/16");
        std::env::set_var("SSO_ALLOW_PRIVATE_IPS", "true");
        assert!(validate_outbound_webhook_url("http://10.0.0.1/hook", "Webhook URL").is_err());
    }

    #[test]
    fn test_webhook_allow_private_ips_enabled_helper() {
        // Boot-time helper used by main.rs to log the security posture.
        let _g = AllowlistGuard::new();
        assert!(!webhook_allow_private_ips_enabled());
        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "true");
        assert!(webhook_allow_private_ips_enabled());
        // Truthy vocabulary mirrors UPSTREAM_ALLOW_PRIVATE_IPS.
        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "1");
        assert!(webhook_allow_private_ips_enabled());
        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "maybe");
        assert!(!webhook_allow_private_ips_enabled());
    }

    // -----------------------------------------------------------------------
    // Issue #1891: dedicated SSO/OIDC discovery context. A configured,
    // trusted IdP at a private IP must be reachable WITHOUT relaxing the
    // upstream-proxy or webhook SSRF guards, and without unblocking
    // metadata / loopback / link-local.
    // -----------------------------------------------------------------------

    #[test]
    fn test_sso_blocks_private_idp_by_default() {
        // Reproduces the regression in #1891: a private-IP IdP is blocked
        // out of the box, with the standard private-network message.
        let _g = AllowlistGuard::new();
        let err = validate_outbound_sso_url(
            "https://10.10.0.8/realms/x/.well-known/openid-configuration",
            "OIDC discovery URL",
        )
        .expect_err("private IdP must be blocked by default");
        assert!(err.to_string().contains("private/internal network"));
    }

    #[test]
    fn test_sso_error_names_the_config_knobs() {
        // The failure must be actionable: name the allowlist knobs so the
        // operator is not left with an opaque VALIDATION_ERROR.
        let _g = AllowlistGuard::new();
        let err = validate_outbound_sso_url(
            "https://10.10.0.8/realms/x/.well-known/openid-configuration",
            "OIDC discovery URL",
        )
        .expect_err("private IdP must be blocked by default");
        let msg = err.to_string();
        assert!(
            msg.contains("AK_SSRF_ALLOW_PRIVATE_CIDRS"),
            "error must mention the preferred CIDR knob: {msg}"
        );
        assert!(
            msg.contains("SSO_ALLOW_PRIVATE_IPS"),
            "error must mention the SSO blanket knob: {msg}"
        );
    }

    #[test]
    fn test_sso_blanket_toggle_unblocks_private_idp() {
        // SSO_ALLOW_PRIVATE_IPS=true allows the configured private IdP.
        let _g = AllowlistGuard::new();
        std::env::set_var("SSO_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_outbound_sso_url(
                "https://10.10.0.8/realms/x/.well-known/openid-configuration",
                "OIDC discovery URL",
            )
            .is_ok(),
            "10.10.0.8 must be allowed for SSO when SSO_ALLOW_PRIVATE_IPS=true"
        );
    }

    #[test]
    fn test_sso_cidr_allowlist_scopes_to_idp_host() {
        // Preferred narrow knob: only the IdP /32 is exempted; another
        // private IP outside the CIDR is still blocked for SSO.
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "10.10.0.8/32");
        assert!(
            validate_outbound_sso_url("https://10.10.0.8/realms/x", "OIDC discovery URL").is_ok(),
            "configured IdP /32 must be allowed via AK_SSRF_ALLOW_PRIVATE_CIDRS"
        );
        assert!(
            validate_outbound_sso_url("https://10.10.0.9/realms/x", "OIDC discovery URL").is_err(),
            "a private IP outside the allowlisted CIDR must stay blocked for SSO"
        );
    }

    #[test]
    fn test_sso_toggle_does_not_relax_upstream_or_webhook() {
        // The whole point of the separate context: enabling SSO private
        // IPs must NOT reopen the upstream-proxy or webhook SSRF surfaces.
        let _g = AllowlistGuard::new();
        std::env::set_var("SSO_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_outbound_url("http://10.10.0.8/upstream", "Upstream URL").is_err(),
            "SSO toggle must not relax the upstream context"
        );
        assert!(
            validate_outbound_webhook_url("http://10.10.0.8/hook", "Webhook URL").is_err(),
            "SSO toggle must not relax the webhook context"
        );
    }

    #[test]
    fn test_upstream_and_webhook_toggles_do_not_relax_sso() {
        // Inverse direction: relaxing the other surfaces must not silently
        // open the SSO surface to arbitrary private IdPs.
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        std::env::set_var("WEBHOOK_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_outbound_sso_url("http://10.10.0.8/realms/x", "OIDC discovery URL").is_err(),
            "upstream/webhook toggles must not relax the SSO context"
        );
    }

    #[test]
    fn test_sso_toggle_still_blocks_metadata_loopback_linklocal() {
        // Hard blocks must hold even with the blanket SSO toggle on.
        let _g = AllowlistGuard::new();
        std::env::set_var("SSO_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_outbound_sso_url(
                "http://169.254.169.254/latest/meta-data",
                "OIDC discovery URL"
            )
            .is_err(),
            "AWS metadata IP must stay blocked for SSO"
        );
        assert!(
            validate_outbound_sso_url("http://[::ffff:169.254.169.254]/", "OIDC discovery URL")
                .is_err(),
            "IPv4-mapped metadata IP must stay blocked for SSO"
        );
        assert!(
            validate_outbound_sso_url("http://127.0.0.1/realms/x", "OIDC discovery URL").is_err(),
            "loopback must stay blocked for SSO"
        );
        assert!(
            validate_outbound_sso_url("http://[::1]/realms/x", "OIDC discovery URL").is_err(),
            "IPv6 loopback must stay blocked for SSO"
        );
        assert!(
            validate_outbound_sso_url("http://169.254.5.5/realms/x", "OIDC discovery URL").is_err(),
            "link-local must stay blocked for SSO"
        );
    }

    #[test]
    fn test_sso_cidr_allowlist_still_blocks_metadata() {
        // Even if an operator over-broadly allowlists a range that contains
        // a metadata IP, the metadata hard-block fires first.
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "169.254.0.0/16");
        assert!(
            validate_outbound_sso_url(
                "http://169.254.169.254/latest/meta-data",
                "OIDC discovery URL"
            )
            .is_err(),
            "metadata IP must stay blocked for SSO even if its range is allowlisted"
        );
    }

    #[test]
    fn test_sso_allows_public_idp() {
        let _g = AllowlistGuard::new();
        assert!(
            validate_outbound_sso_url(
                "https://keycloak.example.com/realms/x/.well-known/openid-configuration",
                "OIDC discovery URL",
            )
            .is_ok(),
            "public IdP must be allowed without any toggle"
        );
    }

    #[test]
    fn test_sso_allow_private_ips_enabled_helper() {
        let _g = AllowlistGuard::new();
        assert!(!sso_allow_private_ips_enabled());
        std::env::set_var("SSO_ALLOW_PRIVATE_IPS", "true");
        assert!(sso_allow_private_ips_enabled());
        std::env::set_var("SSO_ALLOW_PRIVATE_IPS", "1");
        assert!(sso_allow_private_ips_enabled());
        std::env::set_var("SSO_ALLOW_PRIVATE_IPS", "maybe");
        assert!(!sso_allow_private_ips_enabled());
    }

    // -----------------------------------------------------------------------
    // LDAP outbound URL validation (validate_outbound_ldap_url). Reuses the
    // same blocked-host / private-IP rules as validate_outbound_url but
    // accepts the ldap:// / ldaps:// schemes (which the http(s)-only
    // validator rejects).
    // -----------------------------------------------------------------------

    #[test]
    fn test_ldap_allows_public_ldaps_with_port() {
        assert!(
            validate_outbound_ldap_url("ldaps://ldap.example.com:636", "LDAP server URL").is_ok()
        );
    }

    #[test]
    fn test_ldap_allows_public_ldap_default_port() {
        assert!(validate_outbound_ldap_url("ldap://ldap.example.com", "LDAP server URL").is_ok());
    }

    #[test]
    fn test_ldap_rejects_private_ip() {
        let _g = AllowlistGuard::new();
        let err = validate_outbound_ldap_url("ldap://10.0.0.1", "LDAP server URL")
            .expect_err("private IP must be rejected");
        assert!(err.to_string().contains("private/internal network"));
    }

    #[test]
    fn test_ldap_rejects_ipv6_loopback() {
        let err = validate_outbound_ldap_url("ldap://[::1]:389", "LDAP server URL")
            .expect_err("ipv6 loopback must be rejected");
        assert!(err.to_string().contains("private/internal network"));
    }

    #[test]
    fn test_ldap_rejects_localhost() {
        let err = validate_outbound_ldap_url("ldap://localhost", "LDAP server URL")
            .expect_err("localhost must be rejected");
        assert!(err.to_string().contains("is not allowed"));
    }

    #[test]
    fn test_ldap_rejects_docker_service_host() {
        // BLOCKED_HOSTS entry — the string check catches it with no DNS.
        let err = validate_outbound_ldap_url("ldaps://postgres", "LDAP server URL")
            .expect_err("internal docker host must be rejected");
        assert!(err.to_string().contains("is not allowed"));
    }

    #[test]
    fn test_ldap_rejects_non_ldap_scheme() {
        assert!(validate_outbound_ldap_url("http://ldap.example.com", "LDAP server URL").is_err());
        assert!(validate_outbound_ldap_url("https://ldap.example.com", "LDAP server URL").is_err());
        assert!(validate_outbound_ldap_url("ldap.example.com:389", "LDAP server URL").is_err());
    }

    #[test]
    fn test_ldap_rejects_hostname_resolving_to_internal() {
        // Mirror of test_rejects_hostname_resolving_to_internal: a non-listed
        // hostname that resolves to an internal IP must be rejected by the
        // resolution step. Guarded so it does not flake where the name does
        // not resolve (e.g. ak-rt-db is a Docker-network-only name).
        use std::net::ToSocketAddrs;
        let host = "localhost.localdomain";
        let resolves_internal = (host, 0u16)
            .to_socket_addrs()
            .map(|addrs| {
                addrs
                    .into_iter()
                    .any(|a| is_blocked_ip_in(a.ip(), OutboundUrlContext::Upstream))
            })
            .unwrap_or(false);
        if resolves_internal {
            let err = validate_outbound_ldap_url(&format!("ldap://{host}"), "LDAP server URL")
                .expect_err("internal-resolving host must be rejected");
            assert!(err.to_string().contains("private/internal network"));
        }
    }

    #[test]
    fn test_ldap_allow_private_ips_toggle_unblocks() {
        // The existing Upstream escape hatch relaxes LDAP too (no new env var).
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        assert!(
            validate_outbound_ldap_url("ldap://10.0.0.5:389", "LDAP server URL").is_ok(),
            "private LDAP host must be allowed when UPSTREAM_ALLOW_PRIVATE_IPS=true"
        );
    }

    #[test]
    fn test_ldap_cidr_allowlist_relaxes_private() {
        let _g = AllowlistGuard::new();
        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "10.0.0.0/8");
        assert!(validate_outbound_ldap_url("ldap://10.1.2.3", "LDAP server URL").is_ok());
        // Outside the allowlisted CIDR — still blocked.
        assert!(validate_outbound_ldap_url("ldap://192.168.1.1", "LDAP server URL").is_err());
    }

    #[test]
    fn test_ldap_allow_private_ips_still_blocks_metadata_and_loopback() {
        // Even with the blanket toggle, metadata and loopback stay blocked.
        let _g = AllowlistGuard::new();
        std::env::set_var("UPSTREAM_ALLOW_PRIVATE_IPS", "true");
        assert!(validate_outbound_ldap_url("ldap://169.254.169.254", "LDAP server URL").is_err());
        assert!(validate_outbound_ldap_url("ldaps://127.0.0.1:636", "LDAP server URL").is_err());
    }

    #[test]
    fn test_is_blocked_resolved_ip_contract() {
        let _g = AllowlistGuard::new();
        // Loopback / private / metadata are blocked by default.
        assert!(is_blocked_resolved_ip("127.0.0.1".parse().unwrap()));
        assert!(is_blocked_resolved_ip("10.0.0.1".parse().unwrap()));
        assert!(is_blocked_resolved_ip("169.254.169.254".parse().unwrap()));
        assert!(is_blocked_resolved_ip("::1".parse().unwrap()));
        // A public IP passes.
        assert!(!is_blocked_resolved_ip("93.184.216.34".parse().unwrap()));
    }

    // -----------------------------------------------------------------------
    // #4638: an operator whose LDAP server (or any other outbound target)
    // lives on a private network must be told which setting admits it. The
    // allowlist itself is AK_SSRF_ALLOW_PRIVATE_CIDRS (shared by every
    // surface); the refusal must name it, and must NOT advertise it for a
    // cloud-metadata / loopback / link-local address it can never admit.
    // -----------------------------------------------------------------------

    #[test]
    fn test_ldap_private_ip_refusal_names_allowlist_setting_4638() {
        let _g = AllowlistGuard::new();
        let err = validate_outbound_ldap_url("ldap://10.10.10.10:389", "LDAP server URL")
            .expect_err("private LDAP IP must be refused by default");
        let msg = err.to_string();
        assert!(msg.contains("private/internal network"), "msg: {msg}");
        assert!(
            msg.contains("AK_SSRF_ALLOW_PRIVATE_CIDRS"),
            "refusal must name the allowlist setting, got: {msg}"
        );

        std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", "10.10.10.0/24");
        assert!(
            validate_outbound_ldap_url("ldap://10.10.10.10:389", "LDAP server URL").is_ok(),
            "listed CIDR must admit the LDAP server"
        );
    }

    #[test]
    fn test_metadata_refusal_does_not_advertise_allowlist_4638() {
        let _g = AllowlistGuard::new();
        // Even with the containing range listed, metadata stays refused and
        // the message must not suggest a setting that cannot admit it.
        std::env::set_var(
            "AK_SSRF_ALLOW_PRIVATE_CIDRS",
            "169.254.0.0/16,100.64.0.0/10,192.0.0.0/24,fd00::/8",
        );
        for url in [
            "ldap://169.254.169.254:389",
            "ldap://[::ffff:169.254.169.254]:389",
            "ldap://100.100.100.200",
            "ldap://192.0.0.192",
            "ldap://[fd00:ec2::254]",
            "ldaps://127.0.0.1:636",
        ] {
            let msg = validate_outbound_ldap_url(url, "LDAP server URL")
                .expect_err(&format!("{url} must stay refused"))
                .to_string();
            assert!(msg.contains("private/internal network"), "{url}: {msg}");
            assert!(!msg.contains("AK_SSRF_ALLOW_PRIVATE_CIDRS"), "{url}: {msg}");
        }
        for (res, what) in [
            (
                validate_outbound_url("http://169.254.169.254/", "Test URL"),
                "upstream",
            ),
            (
                validate_outbound_sso_url("http://169.254.169.254/", "OIDC issuer URL"),
                "sso",
            ),
        ] {
            let msg = res.expect_err(what).to_string();
            assert!(
                !msg.contains("AK_SSRF_ALLOW_PRIVATE_CIDRS"),
                "{what}: {msg}"
            );
            assert!(!msg.contains("SSO_ALLOW_PRIVATE_IPS"), "{what}: {msg}");
        }
    }

    #[test]
    fn test_private_refusal_names_context_settings_4638() {
        let _g = AllowlistGuard::new();
        let upstream = validate_outbound_url("http://10.1.2.3/", "Remote URL")
            .expect_err("upstream private refused")
            .to_string();
        assert!(
            upstream.contains("AK_SSRF_ALLOW_PRIVATE_CIDRS"),
            "{upstream}"
        );
        let webhook = validate_outbound_webhook_url("http://10.1.2.3/", "Webhook URL")
            .expect_err("webhook private refused")
            .to_string();
        assert!(webhook.contains("AK_SSRF_ALLOW_PRIVATE_CIDRS"), "{webhook}");
        assert!(webhook.contains("WEBHOOK_ALLOW_PRIVATE_IPS"), "{webhook}");
        let sso = validate_outbound_sso_url("http://10.1.2.3/", "OIDC issuer URL")
            .expect_err("sso private refused")
            .to_string();
        assert!(sso.contains("AK_SSRF_ALLOW_PRIVATE_CIDRS"), "{sso}");
        assert!(sso.contains("SSO_ALLOW_PRIVATE_IPS"), "{sso}");
        // The hint is given once, not stacked by the SSO wrapper.
        assert_eq!(sso.matches("SSO_ALLOW_PRIVATE_IPS").count(), 1, "{sso}");
    }

    /// #4676: every SSRF refusal is counted in `ak_ssrf_blocks_total` under
    /// the bounded surface that asked. Cloud metadata is hard-blocked in every
    /// trust class, so no env toggle can change the outcome here.
    #[test]
    fn test_ssrf_blocks_are_counted_by_surface_4676() {
        use crate::services::metrics_service::capture_counters;
        let metadata = "http://169.254.169.254/latest/meta-data/";
        let ((), counted) = capture_counters(|| {
            assert!(validate_outbound_url(metadata, "Upstream URL").is_err());
            assert!(validate_outbound_url(metadata, "Cargo upstream download URL").is_err());
            assert!(validate_outbound_webhook_url(metadata, "Webhook URL").is_err());
            assert!(validate_outbound_sso_url(metadata, "OIDC token endpoint").is_err());
            assert!(validate_outbound_internal_url(metadata, "Scanner adapter URL").is_err());
            assert!(validate_outbound_url(metadata, "Plugin callback URL").is_err());
            assert!(validate_outbound_url(metadata, "Peer endpoint URL").is_err());
            assert!(validate_outbound_ldap_url("ldap://169.254.169.254:389", "LDAP URL").is_err());
            // Allowed and malformed URLs are not SSRF blocks.
            assert!(validate_outbound_url("https://example.com/", "Upstream URL").is_ok());
            assert!(validate_outbound_url("ftp://example.com/", "Upstream URL").is_err());
        });
        let get = |surface: &str| counted.get("ak_ssrf_blocks_total", &[("surface", surface)]);
        assert_eq!(get("upstream"), 2);
        assert_eq!(get("webhook"), 1);
        assert_eq!(get("sso"), 1);
        assert_eq!(get("internal"), 1);
        assert_eq!(get("plugin"), 1);
        assert_eq!(get("peer"), 1);
        assert_eq!(get("ldap"), 1);
        assert_eq!(counted.get("ak_ssrf_blocks_total", &[]), 8);
    }

    // -----------------------------------------------------------------------
    // #5537: OUTBOUND_POLICY_ENV_LOCK cannot hang a test. A re-entry fails at
    // once by name, any other wait is bounded, and a panicking holder frees it.
    // -----------------------------------------------------------------------

    fn panic_text(payload: Box<dyn std::any::Any + Send>) -> String {
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
            .unwrap_or_default()
    }

    /// The shape that hung a CI run for 23 hours: two wiremock upstreams in one
    /// test, the first guard still alive. Before the fix the second call
    /// waited on its own lock forever (this test then fails on the outer
    /// timeout); now it panics at once and names both call sites.
    #[tokio::test]
    async fn a_second_mock_server_in_one_test_fails_by_name_instead_of_hanging_5537() {
        use futures::FutureExt;
        let (_server, _guard) =
            crate::api::handlers::test_db_helpers::non_loopback_mock_server().await;
        let second = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            std::panic::AssertUnwindSafe(
                crate::api::handlers::test_db_helpers::non_loopback_mock_server(),
            )
            .catch_unwind(),
        )
        .await
        .expect("a second non_loopback_mock_server() in one test hung instead of failing (#5537)");
        let msg = panic_text(
            second
                .err()
                .expect("re-entry must panic, not hand out a second guard"),
        );
        assert!(
            msg.contains("re-entered") && msg.contains("tdh::non_loopback_mock_server"),
            "panic must name the re-entry and the call site, got: {msg}"
        );
    }

    /// The sync path refuses a re-entry the same way.
    #[test]
    fn a_blocking_reentry_panics_instead_of_hanging_5537() {
        let _first = lock_outbound_policy_env_blocking("first-site");
        let second = std::panic::catch_unwind(|| {
            let _ = lock_outbound_policy_env_blocking("second-site");
        });
        let msg = panic_text(second.expect_err("blocking re-entry must panic"));
        assert!(
            msg.contains("re-entered by `second-site`") && msg.contains("taken by `first-site`"),
            "got: {msg}"
        );
    }

    /// A lock held by ANOTHER task (not a re-entry) is waited on, but only for
    /// the bound; the panic names the holder.
    #[tokio::test]
    async fn a_held_lock_is_a_bounded_wait_that_names_the_holder_5537() {
        let _held = lock_outbound_policy_env("holder-site").await;
        let started = std::time::Instant::now();
        let waiter = tokio::spawn(lock_outbound_policy_env_within(
            "waiter-site",
            std::time::Duration::from_millis(200),
        ));
        let err = waiter
            .await
            .err()
            .expect("the wait must expire, not succeed");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        let msg = panic_text(err.into_panic());
        assert!(
            msg.contains("`waiter-site` waited") && msg.contains("`holder-site` did not free it"),
            "got: {msg}"
        );
    }

    /// Same bound on the blocking path, from another thread.
    #[test]
    fn a_held_lock_is_a_bounded_blocking_wait_5537() {
        let _held = lock_outbound_policy_env_blocking("holder-site");
        let started = std::time::Instant::now();
        let err = std::thread::spawn(|| {
            let _ = lock_outbound_policy_env_blocking_within(
                "waiter-site",
                std::time::Duration::from_millis(200),
            );
        })
        .join()
        .expect_err("the wait must expire, not succeed");
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
        assert!(panic_text(err).contains("`holder-site` did not free it"));
    }

    /// `tokio::sync::Mutex` does not poison: a test that panics while holding
    /// the lock releases it and clears the holder, so the next test neither
    /// waits nor reads as a re-entry.
    #[tokio::test]
    async fn a_holder_that_panics_releases_the_lock_5537() {
        let crashed = tokio::spawn(async {
            let _guard = lock_outbound_policy_env("crashing-holder").await;
            panic!("test body failed while holding the lock");
        })
        .await;
        assert!(crashed.is_err());
        let again = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            lock_outbound_policy_env_within("next-test", std::time::Duration::from_secs(5)),
        )
        .await
        .expect("lock must be free after its holder panicked");
        // Read while held, so no other test can have set it since.
        let holder = holder_slot().map(|(_, site)| site);
        assert_eq!(
            holder,
            Some("next-test"),
            "the panicked holder must be cleared"
        );
        drop(again);
    }
}
