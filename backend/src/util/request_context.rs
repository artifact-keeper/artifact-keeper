//! Request-scoped context that code below the web layer reads (#6740):
//! the request's correlation ID (#2414), its client IP in two trust grades
//! (#3888), and the read-retry marker of what it did to the database (#5941).
//!
//! The HTTP middleware in `crate::api::middleware::tracing` and
//! `crate::api::middleware::client_ip` resolves both once per request and
//! scopes them as task-locals around the request future; services, audit
//! emitters and permission checks read them here without threading them
//! through every signature. They live in this module, not in the middleware,
//! so that those readers do not depend on the web layer: a task-local must
//! have exactly one owner, and after the coarse crate split (#6741) that owner
//! is the core crate. The middleware modules re-export everything here, so
//! the old paths keep working.

use std::cell::RefCell;
use std::future::Future;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use uuid::Uuid;

/// Hard cap on a correlation ID, in bytes (#2414).
///
/// The header is caller-controlled and unauthenticated, and audited public
/// paths (e.g. login failures) persist the value per event — an unbounded
/// value would let an attacker write hundreds of KB into the audit table,
/// tracing spans, and response headers on every request. 256 bytes is far
/// beyond any real correlation scheme (UUIDs are 36, W3C trace IDs 32).
/// Values over the cap are truncated, and the TRUNCATED value is the
/// canonical ID everywhere: request extension, task-local, trace span,
/// response-header echo, and audit row. Prefix truncation permits deliberate
/// collisions, but callers can already reuse arbitrary IDs — correlation
/// grouping is never authenticated evidence.
pub const CORRELATION_ID_MAX_BYTES: usize = 256;

/// Clamp a correlation value to [`CORRELATION_ID_MAX_BYTES`], cutting at a
/// UTF-8 character boundary. Header-derived values are ASCII (hyper rejects
/// non-visible-ASCII in `to_str`), but programmatic callers of
/// `AuditEntry::correlation` may pass arbitrary UTF-8. Borrows rather than
/// owns so callers copy only the bounded prefix — truncating an owned
/// String would keep the oversized allocation's full capacity alive for as
/// long as the value lives (a whole request scope, per request).
pub(crate) fn clamp_correlation_value(value: &str) -> &str {
    if value.len() > CORRELATION_ID_MAX_BYTES {
        let mut cut = CORRELATION_ID_MAX_BYTES;
        while !value.is_char_boundary(cut) {
            cut -= 1;
        }
        &value[..cut]
    } else {
        value
    }
}

/// Extension that holds the correlation ID for the current request.
///
/// The inner value is private (#2414): every construction path goes through
/// [`CorrelationId::new`]'s clamp, so no caller can smuggle an over-cap
/// value past it with a tuple literal.
#[derive(Debug, Clone)]
pub struct CorrelationId(String);

impl CorrelationId {
    /// Build a correlation ID from a caller-supplied value, clamping it to
    /// [`CORRELATION_ID_MAX_BYTES`] so one canonical (possibly truncated)
    /// value flows to the span, response header, task-local, and audit rows.
    /// Copies only the bounded prefix, never the caller's full buffer.
    pub fn new(id: impl AsRef<str>) -> Self {
        Self(clamp_correlation_value(id.as_ref()).to_owned())
    }

    pub fn generate() -> Self {
        Self(Uuid::new_v4().to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }

    /// The allocated capacity of the held value: the #2414 tests check that
    /// an over-cap input does not keep its whole buffer alive.
    #[cfg(test)]
    pub(crate) fn capacity(&self) -> usize {
        self.0.capacity()
    }
}

impl std::fmt::Display for CorrelationId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

tokio::task_local! {
    /// The correlation ID of the request currently being handled (#2414).
    ///
    /// `correlation_id_middleware` scopes this around the downstream request
    /// future, so anything `.await`ed while handling the request — handlers,
    /// service calls, audit emitters — observes the request's correlation ID
    /// without threading it through every signature. The scope wraps the
    /// future, not the OS task, so it is correct under HTTP/2 multiplexing.
    /// A future detached with `tokio::spawn` does NOT inherit the value;
    /// code that emits audit entries from a detached task must capture the
    /// ID first (no current emitter does).
    static CURRENT_CORRELATION: CorrelationId;
}

/// The correlation ID of the in-flight request, when called from within a
/// request future wrapped by [`correlation_id_middleware`](crate::api::middleware::tracing::correlation_id_middleware); `None` from
/// background jobs, startup code, and detached tasks (#2414).
pub fn current_correlation_id() -> Option<CorrelationId> {
    CURRENT_CORRELATION.try_with(Clone::clone).ok()
}

/// Runs `fut` with [`current_correlation_id`] resolving to `id` — the same
/// scoping the middleware applies to each request. Public so tests (and any
/// future non-HTTP entry point that has its own correlation handle, e.g. a
/// job runner) can establish a scope without standing up a router.
pub async fn with_correlation_scope<F: std::future::Future>(
    id: CorrelationId,
    fut: F,
) -> F::Output {
    CURRENT_CORRELATION.scope(id, fut).await
}

/// Authenticated identity established by HTTP authentication middleware.
#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct RequestPrincipal {
    pub id: Uuid,
    pub username: String,
}

tokio::task_local! {
    static CURRENT_PRINCIPAL: RefCell<Option<RequestPrincipal>>;
}

/// Current authenticated principal; anonymous and detached tasks return None.
pub fn current_principal() -> Option<RequestPrincipal> {
    CURRENT_PRINCIPAL
        .try_with(|principal| principal.borrow().clone())
        .ok()
        .flatten()
}

/// Record identity for protocols that authenticate inside their handler,
/// within the request scope established by the download middleware.
pub fn record_principal(principal: Option<RequestPrincipal>) {
    let _ = CURRENT_PRINCIPAL.try_with(|current| *current.borrow_mut() = principal);
}

/// Scope the authenticated principal around the downstream request future.
pub async fn with_principal_scope<F: Future>(
    principal: Option<RequestPrincipal>,
    fut: F,
) -> F::Output {
    CURRENT_PRINCIPAL.scope(RefCell::new(principal), fut).await
}

/// The two trust grades of resolved client address; see the module docs.
#[derive(Debug, Clone, Copy)]
struct ClientIpContext {
    /// Best-effort address ([`current_client_ip`]): rate-limit keying,
    /// upload guard, telemetry.
    best: Option<IpAddr>,
    /// Authorization-grade address ([`current_verified_client_ip`]):
    /// `allowed_cidrs` (#1849) and auth-audit attribution only.
    verified: Option<IpAddr>,
}

tokio::task_local! {
    /// The resolved client-IP context of the request currently being
    /// handled.
    ///
    /// [`client_ip_context_middleware`](crate::api::middleware::client_ip::client_ip_context_middleware) scopes this around the downstream
    /// request future; the scope wraps the future, not the OS task, so it
    /// is correct under HTTP/2 multiplexing. A future detached with
    /// `tokio::spawn` does NOT inherit the value, which fails closed for
    /// IP-conditioned authorization (#1849): code that needs an address in
    /// a detached task must capture it first with [`current_client_ip`] /
    /// [`current_verified_client_ip`].
    static CURRENT_CLIENT_IP: ClientIpContext;
}

/// The best-effort client IP of the in-flight request, or `None` when
/// called outside a request scope (background jobs, startup, detached
/// tasks) or when the address could not be resolved. Mirrors
/// [`current_correlation_id`].
///
/// This grade is for availability/attribution consumers (rate-limit
/// keying, upload guard, telemetry). Authorization and auth-audit IP
/// attribution MUST use [`current_verified_client_ip`] instead: behind a
/// non-appending proxy this address can be attacker-controlled.
pub fn current_client_ip() -> Option<IpAddr> {
    CURRENT_CLIENT_IP.try_with(|ctx| ctx.best).ok().flatten()
}

/// The authorization-grade client IP of the in-flight request (what
/// `resolve_verified_client_ip` in `api::middleware::client_ip` resolves), or
/// `None` outside a request scope or when the address is not verified. ONLY
/// permission `allowed_cidrs` authorization (#1849) and auth-audit IP
/// attribution may consume this grade; `None` means "client unknown" and
/// those consumers fail closed on it, never treating it as a sentinel address.
pub fn current_verified_client_ip() -> Option<IpAddr> {
    CURRENT_CLIENT_IP
        .try_with(|ctx| ctx.verified)
        .ok()
        .flatten()
}

/// Runs `fut` with BOTH grades resolving to `ip` — an explicitly scoped
/// address asserts a verified fact (the caller established its caller's
/// address out of band), so it is authorization-grade by construction.
/// Signature and semantics are unchanged for existing callers; the
/// middleware uses [`with_client_ip_context`] to scope the two grades
/// independently.
pub async fn with_client_ip_scope<F: Future>(ip: Option<IpAddr>, fut: F) -> F::Output {
    with_client_ip_context(ip, ip, fut).await
}

/// Runs `fut` with [`current_client_ip`] resolving to `best` and
/// [`current_verified_client_ip`] resolving to `verified` — the scoping
/// [`client_ip_context_middleware`](crate::api::middleware::client_ip::client_ip_context_middleware) applies to each request. Public so
/// tests (and any future non-HTTP entry point that can vouch for one grade
/// but not the other) can exercise the fail-closed paths — best-effort
/// address present, verified `None` — without standing up a router.
pub async fn with_client_ip_context<F: Future>(
    best: Option<IpAddr>,
    verified: Option<IpAddr>,
    fut: F,
) -> F::Output {
    CURRENT_CLIENT_IP
        .scope(ClientIpContext { best, verified }, fut)
        .await
}

/// What one request under [`db_read_retry`](crate::api::middleware::db_read_retry::db_read_retry) (#5941) did to the
/// database. The middleware scopes one per request; the statement observer
/// and the write and lost-connection notes below read it.
#[derive(Default)]
pub(crate) struct RequestDb {
    /// A database error on this request was a lost connection.
    pub(crate) lost: AtomicBool,
    /// This request ran (or started) something other than a plain read.
    pub(crate) wrote: AtomicBool,
}

tokio::task_local! {
    pub(crate) static REQUEST_DB: Arc<RequestDb>;
}

pub(crate) fn current() -> Option<Arc<RequestDb>> {
    REQUEST_DB.try_with(Arc::clone).ok()
}

/// Whether the current task runs a request under [`db_read_retry`](crate::api::middleware::db_read_retry::db_read_retry) that has
/// not written yet: only then is a statement worth inspecting. Once a
/// request has written, the verdict cannot change, so sqlx is no longer
/// asked to render its later statements. No allocation, no reference count.
pub(crate) fn observing() -> bool {
    REQUEST_DB
        .try_with(|db| !db.wrote.load(Ordering::Relaxed))
        .unwrap_or(false)
}

/// Note that the current request lost its database connection. A no-op
/// outside a request that runs under [`db_read_retry`](crate::api::middleware::db_read_retry::db_read_retry).
pub(crate) fn note_transient_connection_error() {
    if let Some(db) = current() {
        db.lost.store(true, Ordering::Relaxed);
    }
}

/// Note that the current request did something that must not run twice (a
/// queued download counter, an upstream cache fill). A no-op outside a
/// request that runs under [`db_read_retry`](crate::api::middleware::db_read_retry::db_read_retry).
pub(crate) fn note_write() {
    if let Some(db) = current() {
        db.wrote.store(true, Ordering::Relaxed);
    }
}

/// Spawn `task`, a database write started by the current request, and count
/// the request as having written, so it is never replayed. A task spawned
/// with plain `tokio::spawn` runs outside the request's scope and its
/// statements are not seen by the [`WriteObserver`](crate::api::middleware::db_read_retry::WriteObserver); use this for any
/// spawned write that must not run twice. Outside a request under
/// [`db_read_retry`](crate::api::middleware::db_read_retry::db_read_retry) it is `tokio::spawn`.
pub fn spawn_write<F>(task: F) -> tokio::task::JoinHandle<F::Output>
where
    F: std::future::Future + Send + 'static,
    F::Output: Send + 'static,
{
    note_write();
    tokio::spawn(task)
}
