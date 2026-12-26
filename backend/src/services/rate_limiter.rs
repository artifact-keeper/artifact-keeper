//! The in-memory request limiter and the login limiter state.
//!
//! The middleware that applies them is in `api::middleware::rate_limit`. A
//! limiter's counters are shared by cloning its state; building a second state
//! would hand a caller a second budget.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::services::caller_identity::AuthExtension;
use crate::util::cidr::CidrRange;

/// Set of users, service-account flags, and trusted CIDR ranges that bypass
/// rate limiting.
#[derive(Debug, Clone)]
pub struct RateLimitExemptions {
    pub usernames: HashSet<String>,
    pub exempt_service_accounts: bool,
    /// IPs in any of these ranges bypass the limiter regardless of auth
    /// state. Intended for trusted internal callers (sidecar probes,
    /// service-mesh nodes, in-cluster CI runners). See #969.
    pub trusted_cidrs: Vec<CidrRange>,
}

impl RateLimitExemptions {
    pub fn new(usernames: Vec<String>, exempt_service_accounts: bool) -> Self {
        Self::with_cidrs(usernames, exempt_service_accounts, Vec::new())
    }

    pub fn with_cidrs(
        usernames: Vec<String>,
        exempt_service_accounts: bool,
        trusted_cidrs: Vec<CidrRange>,
    ) -> Self {
        Self {
            usernames: usernames.into_iter().collect(),
            exempt_service_accounts,
            trusted_cidrs,
        }
    }

    pub fn is_exempt(&self, auth: &AuthExtension) -> bool {
        if self.usernames.contains(&auth.username) {
            return true;
        }
        if self.exempt_service_accounts && auth.is_service_account {
            return true;
        }
        false
    }

    /// Whether `ip` falls within any of the trusted CIDR ranges.
    pub fn is_trusted_cidr(&self, ip: IpAddr) -> bool {
        self.trusted_cidrs.iter().any(|cidr| cidr.contains(ip))
    }

    pub fn is_empty(&self) -> bool {
        self.usernames.is_empty() && !self.exempt_service_accounts && self.trusted_cidrs.is_empty()
    }
}

/// Combines a rate limiter with exemption rules, passed as shared state to the middleware.
#[derive(Debug, Clone)]
pub struct RateLimitState {
    pub limiter: Arc<RateLimiter>,
    pub exemptions: Arc<RateLimitExemptions>,
    /// Master on/off switch (driven by `Config::rate_limit_enabled`,
    /// env `RATE_LIMIT_ENABLED`). When `false`, the middleware short-
    /// circuits before touching the limiter so no request is ever limited.
    /// Intended for internal-only / VPN-gated deployments. See #1602.
    pub enabled: bool,
    /// CIDR ranges identifying trusted reverse proxies. `X-Forwarded-For` is
    /// consulted for client-IP resolution **only** when the immediate TCP
    /// peer falls within one of these ranges; otherwise the real TCP peer is
    /// used so a spoofed/rotating `XFF` from an untrusted client cannot steer
    /// or multiply its rate-limit budget. Empty (the default) means `XFF` is
    /// never trusted. Driven by `Config::rate_limit_trusted_proxy_cidrs`
    /// (env `RATE_LIMIT_TRUSTED_PROXY_CIDRS`).
    ///
    /// Within a believed chain the client is the **rightmost** token outside
    /// these ranges — appending proxies preserve a client-supplied prefix, so
    /// the leftmost token is attacker-controlled (GHSA-8jm4-4x6c-6787). Every
    /// hop of a multi-proxy chain must be covered by these ranges; any token
    /// not covered is treated as the client.
    pub trusted_proxies: Arc<Vec<CidrRange>>,
}

/// Per-instance, in-memory rate limiter that tracks requests per key (IP or user ID).
///
/// This limiter is **not shared across replicas**. Each application instance
/// maintains its own counters, so effective per-client limits scale linearly
/// with the number of instances. For multi-instance deployments behind a load
/// balancer, use an ingress-level rate limiter (e.g. NGINX `limit_req`,
/// Envoy, or a cloud WAF) to enforce global limits.
///
/// Uses `std::sync::Mutex` rather than `tokio::sync::RwLock` because the
/// critical section is pure in-memory computation with no async work. A
/// synchronous mutex avoids the overhead of yielding to the Tokio scheduler
/// on every request and prevents task-queue contention that was observed
/// under high-concurrency stress tests (issue #692).
#[derive(Debug)]
pub struct RateLimiter {
    /// Map of key -> (request count, window start time)
    requests: Arc<Mutex<HashMap<String, (u32, Instant)>>>,
    /// Maximum number of requests allowed per window
    pub(crate) max_requests: u32,
    /// Duration of the rate limiting window
    window: Duration,
    /// Fixed name for `ak_rate_limit_rejections_total{limiter}` (#4676).
    name: &'static str,
}

impl RateLimiter {
    /// Create a new rate limiter with the specified limits.
    ///
    /// # Arguments
    /// * `max_requests` - Maximum number of requests allowed per window
    /// * `window_secs` - Duration of the rate limiting window in seconds
    pub fn new(max_requests: u32, window_secs: u64) -> Self {
        Self {
            requests: Arc::new(Mutex::new(HashMap::new())),
            max_requests,
            window: Duration::from_secs(window_secs),
            name: "other",
        }
    }

    /// Name this limiter for `ak_rate_limit_rejections_total{limiter}`
    /// (#4676). Unnamed limiters report `other`.
    pub fn named(mut self, name: &'static str) -> Self {
        self.name = name;
        self
    }

    /// The `limiter` label this limiter's refusals are counted under.
    pub fn name(&self) -> &'static str {
        self.name
    }

    /// Check if a request should be rate limited.
    ///
    /// Returns `Ok(remaining)` with the number of remaining requests if allowed,
    /// or `Err(retry_after_secs)` if the rate limit has been exceeded.
    pub async fn check_rate_limit(&self, key: &str) -> Result<u32, u64> {
        let now = Instant::now();
        let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());

        let entry = requests.entry(key.to_string()).or_insert((0, now));

        // Check if the window has expired
        if now.duration_since(entry.1) >= self.window {
            // Reset the window
            entry.0 = 1;
            entry.1 = now;
            return Ok(self.max_requests.saturating_sub(1));
        }

        // Check if we've exceeded the limit
        if entry.0 >= self.max_requests {
            let retry_after = self.window.as_secs() - now.duration_since(entry.1).as_secs();
            return Err(retry_after.max(1));
        }

        // Increment the counter
        entry.0 += 1;
        Ok(self.max_requests.saturating_sub(entry.0))
    }

    /// Peek at `key`'s budget **without** consuming it.
    ///
    /// Returns `Ok(remaining)` when the bucket still has room, or
    /// `Err(retry_after_secs)` when it is spent. Paired with
    /// [`Self::record_attempt`] for the per-IP login pad budget (#3504), which
    /// charges only attempts that actually failed: the budget must be read
    /// before the handler runs and charged only after it answers, so
    /// [`Self::check_rate_limit`]'s check-and-consume shape does not fit.
    /// Nothing is refused on either side — see [`LoginPadBudget`].
    pub async fn peek_rate_limit(&self, key: &str) -> Result<u32, u64> {
        let now = Instant::now();
        let requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());

        let Some(&(count, window_start)) = requests.get(key) else {
            return Ok(self.max_requests);
        };
        // An expired window is as good as an absent one; the next
        // `record_attempt` restarts it.
        if now.duration_since(window_start) >= self.window {
            return Ok(self.max_requests);
        }
        if count >= self.max_requests {
            let retry_after = self.window.as_secs() - now.duration_since(window_start).as_secs();
            return Err(retry_after.max(1));
        }
        Ok(self.max_requests - count)
    }

    /// Charge one unit against `key`'s budget, starting a fresh window when
    /// the previous one has expired.
    ///
    /// Unlike [`Self::check_rate_limit`] this only records; the split from
    /// [`Self::peek_rate_limit`] is what lets a limiter count *outcomes*
    /// rather than arrivals (#3504).
    pub async fn record_attempt(&self, key: &str) {
        let now = Instant::now();
        let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());

        let entry = requests.entry(key.to_string()).or_insert((0, now));
        if now.duration_since(entry.1) >= self.window {
            entry.0 = 1;
            entry.1 = now;
            return;
        }
        entry.0 = entry.0.saturating_add(1);
    }

    /// Give back one unit [`Self::check_rate_limit`] took from `key`, for a
    /// budget that reserves up front and charges only failures (the device
    /// user-code throttle, #3461). Reserving atomically and refunding
    /// successes, rather than peeking and charging failures afterwards, means
    /// N concurrent attempts cannot all pass the check before any is charged.
    /// A no-op once the window has rolled over or nothing is left to give back.
    pub fn refund_attempt(&self, key: &str) {
        let now = Instant::now();
        let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = requests.get_mut(key) {
            if now.duration_since(entry.1) < self.window {
                entry.0 = entry.0.saturating_sub(1);
            }
        }
    }

    /// The length of this limiter's window.
    pub(crate) fn window(&self) -> Duration {
        self.window
    }

    /// Whether `key` still holds a counter, for tests of the cleanup.
    #[cfg(test)]
    pub(crate) fn tracks(&self, key: &str) -> bool {
        self.requests
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(key)
    }

    /// Clean up expired entries from the rate limiter.
    /// Call this periodically to prevent memory bloat.
    pub async fn cleanup_expired(&self) {
        let now = Instant::now();
        let mut requests = self.requests.lock().unwrap_or_else(|e| e.into_inner());
        requests.retain(|_, (_, window_start)| now.duration_since(*window_start) < self.window);
    }
}

/// State for the login-only rate-limit middleware.
///
/// Wraps the standard [`RateLimitState`] (the shared auth limiter, exemptions,
/// and master switch — used here so the login path honors exactly the same
/// username/service-account exemptions, trusted-CIDR exemptions (#969), and
/// master off-switch (#1602) as [`rate_limit_middleware`]) and adds a global
/// backstop limiter. The auth limiter is keyed per-`(username, source-IP)` so a
/// junk flood against one identity/origin cannot exhaust the budget for other
/// accounts; the backstop bounds the total login volume (and the size of the
/// per-key map) so a username-cycling attacker cannot drive unbounded distinct
/// keys.
#[derive(Debug, Clone)]
pub struct LoginRateLimitState {
    /// Per-`(username, ip)` auth limiter + exemptions + master switch.
    pub inner: RateLimitState,
    /// Global shedding backstop, keyed on a single constant bucket. Capacity is
    /// sized far above any legitimate concurrent-login volume.
    pub backstop: Arc<RateLimiter>,
    /// Per-source-IP budget for the login bcrypt timing pad, charged by
    /// *failed* logins and independent of the username (#3504).
    ///
    /// The per-key bucket above is keyed `login:{username}|{ip}`, so an
    /// attacker enumerating usernames gets a fresh bucket for every candidate
    /// and only the global backstop is left; this one accrues against the
    /// source IP whatever username each attempt named, and is not reset by a
    /// success. It never sheds a request — see [`LoginPadBudget`].
    /// `max_requests == 0` disables it (the pad always runs).
    pub failed_by_ip: Arc<RateLimiter>,
    /// Audit trail for refused logins (#4677): one `LOGIN_RATE_LIMITED` row
    /// per source IP per limiter window. `None` (unit tests, hand-built
    /// routers without a database) records nothing.
    pub audit: Option<Arc<LoginRateLimitAudit>>,
}

/// Which login limiter refused a request (#4677). The label is what the
/// `LOGIN_RATE_LIMITED` row records in `details.reason` and what the
/// `security` log line names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LoginLimiter {
    /// The per-`(username, IP)` bucket (`login_rate_limit_key`).
    PerAccount,
    /// The global login backstop.
    GlobalBackstop,
}

impl LoginLimiter {
    pub fn as_str(self) -> &'static str {
        match self {
            LoginLimiter::PerAccount => "login_per_account",
            LoginLimiter::GlobalBackstop => "login_global_backstop",
        }
    }
}

/// Most `(limiter, source)` pairs [`LoginRateLimitAudit`] remembers at once.
/// Past this, expired pairs are dropped first; if the map is still full the
/// refusal is not audited (the `security` debug line still fires). Each pair
/// costs one audit row per window, so this is also the per-window ceiling
/// on rows the limiter can write.
pub(crate) const LOGIN_AUDIT_MAX_TRACKED: usize = 10_000;

/// Records login rate-limit refusals in the audit trail (#4677) without
/// letting the limiter become an audit-table DoS.
///
/// A flood of refused logins is exactly what the limiter exists for, so
/// writing one row per 429 would turn every throttled brute-force burst into
/// an unbounded insert stream. Instead at most one row is written per source
/// IP per limiter window: the first refusal of a window is audited, the rest
/// of that window is not. The global backstop is not per-client, so its
/// refusals are audited once per backstop window in total, whatever IP they
/// came from; otherwise a caller rotating source addresses (an IPv6 /64)
/// would mint one row per address.
#[derive(Debug)]
pub struct LoginRateLimitAudit {
    pub(crate) db: sqlx::PgPool,
    /// `(limiter, source key)` -> when the last audited refusal was written.
    last_recorded: Mutex<HashMap<(LoginLimiter, String), Instant>>,
}

impl LoginRateLimitAudit {
    pub fn new(db: sqlx::PgPool) -> Self {
        Self {
            db,
            last_recorded: Mutex::new(HashMap::new()),
        }
    }

    /// A fresh audit memory over the same database, for another surface
    /// that shares these limiters (`/v2/token`).
    pub fn for_another_surface(&self) -> Self {
        Self::new(self.db.clone())
    }

    /// Whether a refusal by `limiter` for `source` should be audited now,
    /// given the limiter's `window`. Marks the pair as recorded when it
    /// returns `true`.
    pub(crate) fn should_record(
        &self,
        limiter: LoginLimiter,
        source: &str,
        window: Duration,
    ) -> bool {
        login_audit_should_record(
            &mut self.last_recorded.lock().unwrap_or_else(|e| e.into_inner()),
            limiter,
            source,
            window,
            Instant::now(),
        )
    }
}

/// Pure core of [`LoginRateLimitAudit::should_record`], over an explicit
/// map and clock so the once-per-window contract is unit-testable.
pub(crate) fn login_audit_should_record(
    seen: &mut HashMap<(LoginLimiter, String), Instant>,
    limiter: LoginLimiter,
    source: &str,
    window: Duration,
    now: Instant,
) -> bool {
    let source = match limiter {
        LoginLimiter::PerAccount => source,
        // One bucket for the whole deployment, so one row per window.
        LoginLimiter::GlobalBackstop => "*",
    };
    let key = (limiter, source.to_string());
    if let Some(last) = seen.get(&key) {
        if now.duration_since(*last) < window {
            return false;
        }
    }
    if !seen.contains_key(&key) && seen.len() >= LOGIN_AUDIT_MAX_TRACKED {
        seen.retain(|_, last| now.duration_since(*last) < window);
        if seen.len() >= LOGIN_AUDIT_MAX_TRACKED {
            return false;
        }
    }
    seen.insert(key, now);
    true
}

/// Build the login rate-limit key from a username and the request's client IP.
///
/// Extracted as a pure function so the keyspace contract (one bucket per
/// `(username, ip)` pair) is unit-testable without constructing middleware.
/// Login is case-sensitive at the auth layer (the `WHERE username = $1` lookup
/// uses no `LOWER`/`ILIKE`), so the username is used verbatim to match the auth
/// identity 1:1.
pub fn login_rate_limit_key(username: &str, client_ip: &str) -> String {
    format!("login:{}|{}", username, client_ip)
}
