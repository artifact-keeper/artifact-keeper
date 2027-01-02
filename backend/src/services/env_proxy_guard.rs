//! Destination checks for requests the SSRF-guarded clients send through an
//! environment proxy (#5459, #5109).
//!
//! A request routed through a proxy is never resolved here: `reqwest` hands
//! the destination host name to the proxy (an absolute-form request line for
//! `http://`, `CONNECT host:port` for `https://`), so the connect-time SSRF
//! resolver (`ssrf_dns`) only ever sees the proxy's own name. Left to
//! `reqwest`'s automatic environment proxy, a guarded client applied no
//! destination check at all to a host name it proxied.
//!
//! The guarded clients therefore replace that automatic proxy with an
//! [`EnvProxyGuard`]:
//!
//! - **Routing** ([`EnvProxyGuard::reqwest_proxy`]) reads the same variables
//!   through the same matcher `reqwest` uses (`HTTP_PROXY`/`http_proxy`,
//!   `HTTPS_PROXY`/`https_proxy`, `ALL_PROXY`/`all_proxy`, `NO_PROXY`/
//!   `no_proxy`; upper case first, even when empty), so what goes through the
//!   proxy is unchanged.
//! - **Every new connection** to a destination the proxy would carry is
//!   checked first by a connector layer ([`EnvProxyGuard::layer`]): the host
//!   is resolved asynchronously, with [`LOOKUP_TIMEOUT`], and refused when it
//!   does not resolve or any address is outside the trust class's policy.
//!   A refused destination never reaches the proxy.
//! - **Every plain-HTTP upstream request** is checked again on the upstream
//!   send path ([`check_upstream_request`]): a forward-proxied `http://`
//!   connection is pooled per destination and reused, and a reused
//!   connection never passes the connector layer.
//! - **Redirect hops** the proxy would carry are checked by the redirect
//!   policy with the same fail-closed rule.
//!
//! The proxy still resolves the name itself. An answer that changes between
//! AK's lookup and the proxy's is for the proxy's own destination policy to
//! refuse; `AK_UPSTREAM_ENV_PROXY=ignore` keeps the upstream clients off the
//! environment proxy altogether.
//!
//! Where the backend has no DNS for external names and the proxy resolves
//! them (#6747, #7226), `AK_ENV_PROXY_RESOLVES_DESTINATIONS=true` hands a
//! proxied host name that does not resolve here to the proxy instead of
//! refusing it. IP literals in refused ranges and the blocked host names are
//! still refused without a lookup, a name that resolves here is still
//! checked against its addresses, a lookup that times out is still a
//! refusal, and a single-label name or one under a private suffix
//! (`.internal`, `.local`, `.svc`) that does not resolve stays refused.
//! `NO_PROXY` destinations connect directly and keep the connect-time check.

use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper_util::client::proxy::matcher::{Intercept, Matcher};

use crate::api::validation::{self, BlockReason, HostVerdict, OutboundUrlContext, UnresolvedCause};
use crate::services::ssrf_dns::first_set_env;

/// Longest a proxied destination's lookup may take before it is refused.
///
/// Above glibc's default per-query timeout (`RES_TIMEOUT`, 5 s), so the
/// resolver's own retry of one lost answer can land, and below the upstream
/// clients' default connect timeout (10 s), which bounds this check and the
/// proxy connect together (#6578). A connect timeout set at or below this
/// budget cuts the check off first, see [`warn_if_connect_timeout_cuts_lookup`].
pub(crate) const LOOKUP_TIMEOUT: Duration = Duration::from_secs(6);

/// Warn when the connect timeout read from `var` is not above
/// [`LOOKUP_TIMEOUT`] while upstream requests go through the environment
/// proxy: the connect timeout wraps the destination check, so a slow lookup
/// then fails as a connect timeout, without the refusal's WARN or cause
/// (#6578). Returns whether it warned.
pub(crate) fn warn_if_connect_timeout_cuts_lookup(var: &str, connect: Duration) -> bool {
    if connect > LOOKUP_TIMEOUT
        || upstream_env_proxy_mode() == UpstreamEnvProxyMode::Ignore
        || !EnvProxyGuard::from_env(OutboundUrlContext::Upstream).configured
    {
        return false;
    }
    tracing::warn!(
        variable = var,
        connect_secs = connect.as_secs(),
        lookup_budget_secs = LOOKUP_TIMEOUT.as_secs(),
        "{var} is not above the DNS check of destinations sent through the environment \
         proxy: a slow lookup fails as a connect timeout, without the refusal's cause"
    );
    true
}

/// Environment variable selecting [`UpstreamEnvProxyMode`].
pub const UPSTREAM_ENV_PROXY_VAR: &str = "AK_UPSTREAM_ENV_PROXY";

/// Whether the upstream clients (`http_client::base_client_builder` and
/// everything built on it) use the environment proxy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamEnvProxyMode {
    /// Use it, checking each destination first (the default).
    Check,
    /// Never use it: connect directly, under the connect-time SSRF resolver.
    Ignore,
}

/// Read [`UPSTREAM_ENV_PROXY_VAR`]: `check` (or unset) or `ignore`, either
/// case. Any other value is reported once and read as `check`, which keeps
/// the destination checks and the deployment's routing.
pub fn upstream_env_proxy_mode() -> UpstreamEnvProxyMode {
    let raw = std::env::var(UPSTREAM_ENV_PROXY_VAR).unwrap_or_default();
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "check" => UpstreamEnvProxyMode::Check,
        "ignore" => UpstreamEnvProxyMode::Ignore,
        _ => {
            static WARN_ONCE: std::sync::Once = std::sync::Once::new();
            WARN_ONCE.call_once(|| {
                tracing::warn!(
                    value = %raw,
                    "{UPSTREAM_ENV_PROXY_VAR} must be `check` or `ignore`; using `check`"
                );
            });
            UpstreamEnvProxyMode::Check
        }
    }
}

/// Environment variable that, when `true`, lets the guarded clients hand a
/// proxied host name that does not resolve here to the environment proxy
/// (see the module docs). Off by default.
pub const ENV_PROXY_RESOLVES_DESTINATIONS_VAR: &str = "AK_ENV_PROXY_RESOLVES_DESTINATIONS";

/// Read [`ENV_PROXY_RESOLVES_DESTINATIONS_VAR`]: `true` or `1` turns it on,
/// unset, empty, `false` or `0` leaves it off. Any other value is reported
/// once and read as off.
pub fn env_proxy_resolves_destinations() -> bool {
    let raw = std::env::var(ENV_PROXY_RESOLVES_DESTINATIONS_VAR).unwrap_or_default();
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" => true,
        "" | "false" | "0" => false,
        _ => {
            static WARN_ONCE: std::sync::Once = std::sync::Once::new();
            WARN_ONCE.call_once(|| {
                tracing::warn!(
                    value = %raw,
                    "{ENV_PROXY_RESOLVES_DESTINATIONS_VAR} must be `true` or `false`, using `false`"
                );
            });
            false
        }
    }
}

/// Suffixes of private names (reserved ones like `.internal`, mDNS `.local`,
/// RFC 8375 `.home.arpa`, and common internal zones such as Kubernetes
/// `.svc` or Consul). A name under one is never a public upstream, so it is
/// not left to the proxy.
const PRIVATE_USE_SUFFIXES: &[&str] = &[
    "internal",
    "local",
    "localdomain",
    "home.arpa",
    "svc",
    "consul",
    "lan",
    "corp",
    "home",
    "intranet",
    "private",
    "test",
];

/// Whether the first set of `names` holds a proxy URL, as the matcher reads
/// it: empty or blank counts as unset, and the matcher ignores every variable
/// in a CGI process.
fn env_proxy_var_set(names: [&str; 2]) -> bool {
    std::env::var_os("REQUEST_METHOD").is_none() && !first_set_env(names).trim().is_empty()
}

/// Whether `HTTP_PROXY`, `HTTPS_PROXY` or `ALL_PROXY` holds a proxy URL.
pub(crate) fn env_proxy_configured() -> bool {
    [
        ["HTTP_PROXY", "http_proxy"],
        ["HTTPS_PROXY", "https_proxy"],
        ["ALL_PROXY", "all_proxy"],
    ]
    .into_iter()
    .any(env_proxy_var_set)
}

/// Whether a host name the local resolver could not answer may be left to
/// the proxy. A single-label name is an internal host the proxy would find
/// through its own search domains, so it stays refused, like a name under
/// [`PRIVATE_USE_SUFFIXES`] or one whose last label is not a TLD (numeric
/// or hex, an IP spelling that was not parsed as one).
fn delegable_name(name: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    let Some((_, tld)) = name.rsplit_once('.') else {
        return false;
    };
    let ip_like = tld.starts_with("0x") || tld.bytes().all(|b| b.is_ascii_digit());
    !ip_like
        && !PRIVATE_USE_SUFFIXES
            .iter()
            .any(|suffix| name == *suffix || name.ends_with(&format!(".{suffix}")))
}

/// Resolve a host name to its addresses. Injectable so tests can pin
/// answers; production uses [`system_lookup`].
pub(crate) type Lookup = Arc<
    dyn Fn(String) -> Pin<Box<dyn Future<Output = std::io::Result<Vec<IpAddr>>> + Send>>
        + Send
        + Sync,
>;

/// Most proxied-destination lookups waiting on the system resolver at once.
/// A slot is released when [`LOOKUP_TIMEOUT`] drops the lookup, while its
/// blocking-pool thread keeps running until the resolver gives up, so this
/// bounds the lookups in flight within the budget, not those threads.
const MAX_CONCURRENT_LOOKUPS: usize = 32;

#[cfg(test)]
thread_local! {
    /// Test override of the resolver [`EnvProxyGuard::from_env`] uses, for a
    /// client built on this thread.
    pub(crate) static TEST_LOOKUP: std::cell::RefCell<Option<Lookup>> =
        const { std::cell::RefCell::new(None) };
}

/// The system resolver, bounded by [`MAX_CONCURRENT_LOOKUPS`]. The check
/// bounds it by [`LOOKUP_TIMEOUT`], so a lookup still waiting for a slot
/// when the budget runs out is refused as timed out too.
fn system_lookup() -> Lookup {
    static SLOTS: tokio::sync::Semaphore =
        tokio::sync::Semaphore::const_new(MAX_CONCURRENT_LOOKUPS);
    Arc::new(|host: String| {
        Box::pin(async move {
            let _slot = SLOTS.acquire().await.map_err(std::io::Error::other)?;
            let addrs = tokio::net::lookup_host((host.as_str(), 0)).await?;
            Ok(addrs.map(|a| a.ip()).collect())
        })
    })
}

/// The environment proxy of one guarded client and the destination check it
/// applies (see the module docs).
#[derive(Clone)]
pub(crate) struct EnvProxyGuard {
    matcher: Arc<Matcher>,
    ctx: OutboundUrlContext,
    lookup: Lookup,
    /// Whether a proxy variable is set at all (read from the variables, not
    /// from the matcher, so no `NO_PROXY` entry can turn it off); when not,
    /// the connector layer has nothing to check.
    configured: bool,
    /// Whether a variable that covers `http://` is set.
    plain_http: bool,
    /// [`ENV_PROXY_RESOLVES_DESTINATIONS_VAR`] as read when the guard was
    /// built.
    delegate_unresolved: bool,
}

impl EnvProxyGuard {
    /// The environment proxy as `reqwest` would read it now, for the trust
    /// class `ctx`.
    pub(crate) fn from_env(ctx: OutboundUrlContext) -> Self {
        #[cfg(test)]
        if let Some(lookup) = TEST_LOOKUP.with(|l| l.borrow().clone()) {
            return Self::with_lookup(ctx, lookup);
        }
        Self::with_lookup(ctx, system_lookup())
    }

    /// [`Self::from_env`] with `lookup` in place of the system resolver.
    pub(crate) fn with_lookup(ctx: OutboundUrlContext, lookup: Lookup) -> Self {
        let plain_http = env_proxy_var_set(["ALL_PROXY", "all_proxy"])
            || env_proxy_var_set(["HTTP_PROXY", "http_proxy"]);
        Self {
            matcher: Arc::new(Matcher::from_system()),
            ctx,
            lookup,
            configured: plain_http || env_proxy_var_set(["HTTPS_PROXY", "https_proxy"]),
            plain_http,
            delegate_unresolved: env_proxy_resolves_destinations(),
        }
    }

    /// Whether the environment proxy would carry a request for `url`.
    ///
    /// Always asks the matcher, which is cheap: a probe destination could be
    /// named by a `NO_PROXY` suffix (`.invalid`) and would then report no
    /// proxy while real hosts are still proxied.
    pub(crate) fn proxies(&self, url: &reqwest::Url) -> bool {
        url.as_str()
            .parse::<http::Uri>()
            .is_ok_and(|uri| self.matcher.intercept(&uri).is_some())
    }

    /// Whether plain-HTTP destinations may go through the environment proxy
    /// (forward-proxied, so a pooled connection is reused per destination):
    /// a variable covering `http://` is set.
    pub(crate) fn proxies_plain_http(&self) -> bool {
        self.plain_http
    }

    /// The routing half: a `reqwest` proxy that sends a request where the
    /// environment proxy would, credentials included. It does no checking;
    /// [`Self::layer`] and [`check_upstream_request`] do.
    pub(crate) fn reqwest_proxy(&self) -> reqwest::Proxy {
        let matcher = Arc::clone(&self.matcher);
        reqwest::Proxy::custom(move |url| {
            let dst: http::Uri = url.as_str().parse().ok()?;
            matcher.intercept(&dst).map(|i| intercept_proxy_url(&i))
        })
    }

    /// The connector layer that checks each new connection's destination.
    pub(crate) fn layer(&self) -> ProxiedDestinationLayer {
        ProxiedDestinationLayer {
            guard: self.clone(),
        }
    }

    /// Check `host` (a name or IP literal, possibly bracketed) as a
    /// destination about to be handed to the proxy: refused when the policy
    /// refuses the name or any address, or when it does not resolve (unless
    /// [`Self::delegates`] leaves it to the proxy).
    pub(crate) async fn check(&self, host: &str) -> Result<(), BlockReason> {
        let name = match validation::host_verdict(host, self.ctx) {
            HostVerdict::Blocked(reason) => return Err(reason),
            HostVerdict::Allowed => return Ok(()),
            HostVerdict::Resolve(name) => name,
        };
        let cause = match tokio::time::timeout(LOOKUP_TIMEOUT, (self.lookup)(name)).await {
            Err(_) => UnresolvedCause::TimedOut,
            Ok(Ok(ips)) if !ips.is_empty() => {
                return match validation::first_blocked_ip(ips, self.ctx) {
                    Some(reason) => Err(reason),
                    None => Ok(()),
                };
            }
            Ok(Ok(_)) => UnresolvedCause::NoAddresses,
            Ok(Err(err)) => UnresolvedCause::ResolverError(err.to_string()),
        };
        let reason = BlockReason::Unresolved(host.to_string(), Some(cause));
        if self.delegates(&reason) {
            return Ok(());
        }
        Err(reason)
    }

    /// Whether `reason` is a name the resolver here answered without an
    /// address and [`ENV_PROXY_RESOLVES_DESTINATIONS_VAR`] leaves it to the
    /// proxy.
    fn delegates(&self, reason: &BlockReason) -> bool {
        let BlockReason::Unresolved(host, Some(cause)) = reason else {
            return false;
        };
        // A lookup that runs past LOOKUP_TIMEOUT is no answer at all, so a
        // slow or saturated resolver does not turn a name into one the proxy
        // carries. A resolver that gives up sooner on its own (`options
        // timeout:1` in resolv.conf) reports an error and the name is
        // delegated, even one that normally resolves here to a refused
        // address, so the proxy's policy must cover those names too.
        if !self.delegate_unresolved || *cause == UnresolvedCause::TimedOut || !delegable_name(host)
        {
            return false;
        }
        tracing::debug!(
            target: "security",
            destination = %host,
            cause = %cause,
            surface = self.ctx.ssrf_surface(),
            "{ENV_PROXY_RESOLVES_DESTINATIONS_VAR}: leaving a destination that does not resolve here to the environment proxy"
        );
        crate::services::metrics_service::record_env_proxy_delegated(self.ctx.ssrf_surface());
        true
    }

    /// The redirect policy's check of a hop the proxy would carry: like
    /// [`Self::check`], with the lookup done in place.
    pub(crate) fn check_redirect(&self, url: &reqwest::Url) -> Option<BlockReason> {
        validation::is_blocked_url_fail_closed(url, self.ctx)
            .filter(|reason| !self.delegates(reason))
    }

    /// Log and count one refused proxied destination.
    fn record_refusal(&self, destination: &str, reason: &BlockReason) {
        tracing::warn!(
            target: "security",
            destination = %destination,
            reason = reason.metric_label(),
            cause = reason.unresolved_cause().map(tracing::field::display),
            surface = self.ctx.ssrf_surface(),
            "refusing to send a disallowed destination through the environment proxy"
        );
        crate::services::metrics_service::record_outbound_url_blocked(
            reason.metric_label(),
            "environment proxy destination",
        );
        crate::services::metrics_service::record_ssrf_block(self.ctx.ssrf_surface());
    }

    /// Check `url` as a destination the proxy would carry, recording a
    /// refusal. `Ok` when the proxy would not carry it.
    pub(crate) async fn check_url(&self, url: &reqwest::Url) -> Result<(), BlockReason> {
        if !self.proxies(url) {
            return Ok(());
        }
        let Some(host) = url.host_str() else {
            return Ok(());
        };
        let result = self.check(host).await;
        if let Err(reason) = &result {
            self.record_refusal(&redacted_origin(url), reason);
        }
        result
    }
}

/// `scheme://host:port` of `url`, without userinfo, path or query.
fn redacted_origin(url: &reqwest::Url) -> String {
    url.origin().ascii_serialization()
}

/// The error a refused proxied destination fails with, worded so
/// [`crate::services::ssrf_refusal::is_ssrf_refusal_error`] recognizes it.
fn refusal_error() -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!(
            "proxied destination {}",
            crate::services::ssrf_refusal::CONNECT_REFUSAL_PHRASE
        ),
    )
}

/// The destination of a `reqwest` connector request, read from its `Debug`
/// form (`Unnameable(http://host:port/)`): the type is deliberately
/// unnameable and exposes nothing else. `None` when the form changes, which
/// the layer treats as a refusal so a `reqwest` upgrade cannot silently
/// switch the check off (the routing tests then fail).
pub(crate) fn destination_from_connector_request(debug: &str) -> Option<http::Uri> {
    let inner = debug.strip_prefix("Unnameable(")?.strip_suffix(')')?;
    let uri: http::Uri = inner.parse().ok()?;
    uri.host()?;
    Some(uri)
}

/// See [`EnvProxyGuard::layer`].
#[derive(Clone)]
pub(crate) struct ProxiedDestinationLayer {
    guard: EnvProxyGuard,
}

impl<S> tower::Layer<S> for ProxiedDestinationLayer {
    type Service = ProxiedDestinationService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ProxiedDestinationService {
            inner,
            guard: self.guard.clone(),
        }
    }
}

/// See [`EnvProxyGuard::layer`].
#[derive(Clone)]
pub(crate) struct ProxiedDestinationService<S> {
    inner: S,
    guard: EnvProxyGuard,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

impl<S, Req> tower::Service<Req> for ProxiedDestinationService<S>
where
    S: tower::Service<Req, Error = BoxError> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Response: Send + 'static,
    Req: std::fmt::Debug + Send + 'static,
{
    type Response = S::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Req) -> Self::Future {
        // The readied service handles this call; a fresh clone takes its
        // place (tower's clone-and-swap).
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let guard = self.guard.clone();
        let dst = guard
            .configured
            .then(|| destination_from_connector_request(&format!("{req:?}")));
        Box::pin(async move {
            match dst {
                None => {}
                Some(None) => {
                    let reason = BlockReason::Unresolved("<unreadable destination>".into(), None);
                    guard.record_refusal("<unreadable destination>", &reason);
                    return Err(Box::new(refusal_error()) as BoxError);
                }
                Some(Some(dst)) => {
                    let checked = match reqwest::Url::parse(&dst.to_string()) {
                        Ok(url) => guard.check_url(&url).await,
                        Err(_) => {
                            let reason = BlockReason::Unresolved(dst.to_string(), None);
                            guard.record_refusal("<unparseable destination>", &reason);
                            Err(reason)
                        }
                    };
                    if checked.is_err() {
                        return Err(Box::new(refusal_error()) as BoxError);
                    }
                }
            }
            inner.call(req).await
        })
    }
}

/// Test override of the guard [`check_upstream_request`] uses, so a test
/// need not keep the proxy variables set while it sends.
#[cfg(test)]
pub(crate) static TEST_UPSTREAM_GUARD: std::sync::Mutex<Option<EnvProxyGuard>> =
    std::sync::Mutex::new(None);

/// The installed [`TEST_UPSTREAM_GUARD`], if any.
#[cfg(test)]
fn test_upstream_guard() -> Option<EnvProxyGuard> {
    TEST_UPSTREAM_GUARD
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone()
}

/// No override outside tests.
#[cfg(not(test))]
fn test_upstream_guard() -> Option<EnvProxyGuard> {
    None
}

/// The per-request half for the upstream send path
/// (`upstream_tracing::send_upstream_audited`): a plain-HTTP destination the
/// environment proxy would carry is checked before every request, because a
/// reused forward-proxy connection skips the connector layer. HTTPS needs no
/// per-request check: a reused `CONNECT` tunnel stays at the address the
/// proxy reached when the tunnel, checked by the layer, was opened.
///
/// Only for a request sent by a client that uses the environment proxy (the
/// shared upstream client); a per-repository `direct`/`explicit` client is
/// not routed by it and is skipped by the caller.
pub(crate) async fn check_upstream_request(url: &reqwest::Url) -> reqwest::Result<()> {
    let overridden = test_upstream_guard();
    if url.scheme() != "http"
        || (overridden.is_none() && upstream_env_proxy_mode() == UpstreamEnvProxyMode::Ignore)
    {
        return Ok(());
    }
    let guard = overridden.unwrap_or_else(|| EnvProxyGuard::from_env(OutboundUrlContext::Upstream));
    match guard.check_url(url).await {
        Ok(()) => Ok(()),
        Err(_) => Err(refusal_reqwest_error().await),
    }
}

/// A `reqwest::Error` carrying the connect-time SSRF refusal, for a request
/// refused before it was sent. `reqwest` offers no constructor, so this
/// issues a request to the refused-destination host, which the SSRF resolver
/// refuses before any lookup: nothing leaves the process.
async fn refusal_reqwest_error() -> reqwest::Error {
    static CLIENT: std::sync::LazyLock<reqwest::Client> = std::sync::LazyLock::new(|| {
        crate::services::http_client::plain_client_builder()
            .no_proxy()
            .dns_resolver(crate::services::ssrf_dns::ssrf_guard_resolver_exempting(
                Default::default(),
            ))
            .build()
            .expect("build the SSRF refusal client")
    });
    let url = format!(
        "http://{}/",
        crate::services::ssrf_dns::REFUSED_DESTINATION_PROXY_HOST
    );
    match CLIENT.get(url).send().await {
        Err(err) => err,
        Ok(_) => unreachable!("the SSRF resolver refuses the refused-destination host"),
    }
}

/// The environment proxy `intercept` names, as a URL `reqwest` accepts,
/// credentials included. The matcher keeps an `http(s)` proxy's credentials
/// only as a `Proxy-Authorization` value, so they are decoded back into the
/// URL's userinfo, which `reqwest` turns into the same header.
pub(crate) fn intercept_proxy_url(intercept: &Intercept) -> reqwest::Url {
    let mut url = match reqwest::Url::parse(&intercept.uri().to_string()) {
        Ok(url) => url,
        // Unreachable for a URI the matcher built; a proxy named this way
        // cannot connect, so the request fails rather than going direct.
        Err(_) => reqwest::Url::parse(&format!(
            "http://{}/",
            crate::services::ssrf_dns::REFUSED_DESTINATION_PROXY_HOST
        ))
        .expect("valid URL"),
    };
    let credentials = intercept
        .raw_auth()
        .map(|(user, pass)| (user.to_string(), pass.to_string()))
        .or_else(|| intercept.basic_auth().and_then(decode_basic_auth));
    if let Some((user, pass)) = credentials {
        // Only fails for a URL that cannot carry userinfo, which an
        // `http(s)`/`socks` proxy URL always can.
        let _ = url.set_username(&user);
        let _ = url.set_password((!pass.is_empty()).then_some(pass.as_str()));
    }
    url
}

/// `user` and `password` from a `Basic` `Proxy-Authorization` value.
pub(crate) fn decode_basic_auth(value: &reqwest::header::HeaderValue) -> Option<(String, String)> {
    use base64::Engine as _;
    let encoded = value.to_str().ok()?.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (user, pass) = decoded.split_once(':')?;
    Some((user.to_string(), pass.to_string()))
}
