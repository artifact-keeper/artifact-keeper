//! Shared test scaffolding for DB-backed handler tests.
//!
//! Every helper here is a no-op stub when `DATABASE_URL` is unset (so the
//! tests skip cleanly in environments without Postgres). The CI coverage
//! job seeds Postgres + applies migrations before running `cargo llvm-cov
//! --lib`, so these helpers are exercised in CI and instrument the
//! handler-call paths refactored to use `proxy_helpers`.
//!
//! Tests in sibling modules call:
//!
//!     use crate::api::handlers::test_db_helpers as tdh;
//!     let Some(pool) = tdh::try_pool().await else { return; };

#![allow(dead_code)]
// streaming-invariant: test scaffolding exempt — buffering response bodies in
// DB-backed handler tests is not an artifact path (#1608).
#![allow(clippy::disallowed_methods)]

use std::path::PathBuf;
use std::sync::Arc;

use axum::body::{to_bytes, Body};
use axum::http::{Request, StatusCode};
use axum::{Extension, Router};
use bytes::Bytes;
use sqlx::PgPool;
use tower::ServiceExt;
use uuid::Uuid;

use crate::api::middleware::auth::AuthExtension;
use crate::api::{AppState, SharedState};
use crate::config::Config;
use crate::models::user::User;

/// Connect to the test database.
///
/// Returns `None` only when no database is configured/reachable **and** the DB
/// is not required, so DB-free local runs no-op gracefully. When the CI
/// require-DB signal ([`crate::testing::REQUIRE_DB_ENV`]) is set, a missing
/// `DATABASE_URL` or a connect failure PANICS instead of skipping, so an
/// unreachable database can no longer silently "fiction-green" the suite
/// (#2924).
pub(crate) async fn try_pool() -> Option<PgPool> {
    crate::testing::try_pool_with(3).await
}

/// Serializes the narrowly-scoped SSRF allowlist mutation used by handler
/// tests that need a wiremock upstream. Production correctly blocks loopback,
/// so the mock listens on the host's non-loopback address and only that /32 or
/// /128 is allowlisted for the lifetime of the guard.
/// It is the same lock the outbound-policy unit tests take
/// (`validation::OUTBOUND_POLICY_ENV_LOCK`), so the two never interleave.
///
/// One guard per test: the lock is not re-entrant, so a second
/// `non_loopback_mock_server()` (or `mock_upstream`) while the first guard is
/// alive panics at once naming both call sites, instead of waiting on itself
/// forever as it did before #5537.
pub struct SsrfTestAllowlistGuard {
    _lock: crate::api::validation::OutboundPolicyEnvLock,
    previous: Option<String>,
}

impl Drop for SsrfTestAllowlistGuard {
    fn drop(&mut self) {
        match &self.previous {
            Some(value) => std::env::set_var("AK_SSRF_ALLOW_PRIVATE_CIDRS", value),
            None => std::env::remove_var("AK_SSRF_ALLOW_PRIVATE_CIDRS"),
        }
    }
}

/// An upstream that accepts connections and never answers (#5823): the
/// member a virtual-member-deadline test leaves out. Unlike a wiremock
/// response with `set_delay`, it cannot answer late on a slow runner, so the
/// test's outcome depends only on the deadline, never on timing. Dropping it
/// closes the listener and every connection it holds.
pub struct SilentUpstream {
    uri: String,
    task: tokio::task::JoinHandle<()>,
}

impl SilentUpstream {
    /// Bind `127.0.0.1` on an ephemeral port.
    pub(crate) async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the silent upstream");
        let uri = format!("http://{}", listener.local_addr().expect("local addr"));
        let task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                held.push(socket);
            }
        });
        Self { uri, task }
    }

    /// `http://127.0.0.1:<port>`, like `MockServer::uri`.
    pub fn uri(&self) -> String {
        self.uri.clone()
    }
}

impl Drop for SilentUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub struct NoProxyGuard {
    previous_upper: Option<String>,
    previous_lower: Option<String>,
}

impl Drop for NoProxyGuard {
    fn drop(&mut self) {
        match &self.previous_upper {
            Some(v) => std::env::set_var("NO_PROXY", v),
            None => std::env::remove_var("NO_PROXY"),
        }
        match &self.previous_lower {
            Some(v) => std::env::set_var("no_proxy", v),
            None => std::env::remove_var("no_proxy"),
        }
    }
}

/// Keep HTTP(S)_PROXY from swallowing the wiremock listener. Restored on
/// drop (including panic) so it shares the same restore discipline as
/// [`non_loopback_mock_server`].
pub fn pin_no_proxy(server: &wiremock::MockServer) -> NoProxyGuard {
    let host = server
        .uri()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .split(['/', ':'])
        .next()
        .unwrap_or("")
        .to_string();
    let previous_upper = std::env::var("NO_PROXY").ok();
    let previous_lower = std::env::var("no_proxy").ok();
    if !host.is_empty() {
        let mut no_proxy = previous_upper.clone().unwrap_or_default();
        if !no_proxy
            .split(',')
            .any(|entry| entry.trim().eq_ignore_ascii_case(&host))
        {
            if !no_proxy.is_empty() && !no_proxy.ends_with(',') {
                no_proxy.push(',');
            }
            no_proxy.push_str(&host);
            std::env::set_var("NO_PROXY", &no_proxy);
            std::env::set_var("no_proxy", &no_proxy);
        }
    }
    NoProxyGuard {
        previous_upper,
        previous_lower,
    }
}

/// Start wiremock on a non-loopback interface accepted by the upstream SSRF
/// policy, returning a guard that restores the process environment on drop.
pub(crate) async fn non_loopback_mock_server() -> (wiremock::MockServer, SsrfTestAllowlistGuard) {
    let lock =
        crate::api::validation::lock_outbound_policy_env("tdh::non_loopback_mock_server").await;
    let previous = std::env::var("AK_SSRF_ALLOW_PRIVATE_CIDRS").ok();
    let probe = std::net::UdpSocket::bind("0.0.0.0:0").expect("bind route probe");
    probe.connect("8.8.8.8:80").expect("connect route probe");
    let bind_ip = probe.local_addr().expect("read route probe address").ip();
    std::env::set_var(
        "AK_SSRF_ALLOW_PRIVATE_CIDRS",
        format!("{bind_ip}/{}", if bind_ip.is_ipv4() { 32 } else { 128 }),
    );
    let listener = std::net::TcpListener::bind((bind_ip, 0)).expect("bind wiremock listener");
    let server = wiremock::MockServer::builder()
        .listener(listener)
        .start()
        .await;
    (
        server,
        SsrfTestAllowlistGuard {
            _lock: lock,
            previous,
        },
    )
}

/// Start a server on another port of `server`'s address, which is another
/// origin, and make `server` answer `status` on two paths: `moved` redirects to
/// `target` on the new server and `renamed` to `target` on `server` itself.
/// The caller mounts `target`.
pub(crate) async fn mount_redirects(
    server: &wiremock::MockServer,
    status: u16,
    moved: &str,
    renamed: &str,
    target: &str,
) -> wiremock::MockServer {
    let listener =
        std::net::TcpListener::bind((server.address().ip(), 0)).expect("bind another origin");
    let other = wiremock::MockServer::builder()
        .listener(listener)
        .start()
        .await;
    for (from, to) in [
        (moved, format!("{}{target}", other.uri())),
        (renamed, target.to_string()),
    ] {
        wiremock::Mock::given(wiremock::matchers::path(from))
            .respond_with(
                wiremock::ResponseTemplate::new(status).insert_header("location", to.as_str()),
            )
            .mount(server)
            .await;
    }
    other
}

/// Open a dedicated Postgres session and take `pg_advisory_lock(lock_key)`,
/// blocking until the lock is free. Returns `None` — which the `*_serial_lock`
/// guards below surface as an inert guard — when no database is configured or
/// the session cannot be established, mirroring [`try_pool`] so DB-free
/// environments no-op cleanly.
///
/// The connect itself is HARD-BOUNDED (#2986): unlike the pooled path in
/// [`crate::testing::try_pool_with`], whose `acquire_timeout` bounds
/// connection establishment, a raw `PgConnection::connect` has no client-side
/// timeout. A listener that accepts TCP but never completes the Postgres
/// handshake (e.g. a dead container's still-forwarded :5432) therefore parked
/// the guard — and every test queued behind the same module lock — forever.
/// The 30s bound matches the pooled path's pressure budget; an expired bound
/// routes through the same skip-or-fail decision as a connect error.
async fn serial_lock_session(lock_key: i64) -> Option<sqlx::PgConnection> {
    let url = crate::testing::require_db_url()?;
    let connect = crate::testing::bounded_connect(&url).await;
    let mut conn = crate::testing::on_connect_result(connect)?;
    if sqlx::query("SELECT pg_advisory_lock($1)")
        .bind(lock_key)
        .execute(&mut conn)
        .await
        .is_err()
    {
        return None;
    }
    Some(conn)
}

/// Advisory-lock key for [`scan_dedup_serial_lock`] (#2000).
///
/// A single-key `pg_advisory_lock(bigint)` — a lock space distinct from the
/// two-key `pg_advisory_xact_lock(int4, int4)` used by
/// `ScanResultService::prepare_scan_placeholder` and from the scheduler locks
/// (9001-9099) documented in `scan_result_service`, so it cannot collide with
/// application locks.
const SCAN_DEDUP_TEST_LOCK_KEY: i64 = 0x5644_2000; // "SD" + issue #2000

/// Cross-process serialization guard for the DB-backed scan-dedup tests
/// (#2000). Holds a Postgres *session* advisory lock on a dedicated
/// connection; the lock is released when the guard is dropped (its connection
/// closes, ending the session), including on panic.
///
/// This exists because the `Code Coverage` CI job runs the suite under
/// `cargo nextest`, which executes **each test in its own process**. An
/// in-process `Mutex` (or the `serial_test` crate) therefore does NOT
/// serialize tests across nextest processes. A database advisory lock does:
/// every test process contends for the same key in the shared database, so
/// only one scan-dedup test mutates `scan_results` at a time. That removes the
/// cross-test interference that made
/// `scanner_service::tests::test_prepare_artifact_scan_without_bypass_reuses_existing`
/// intermittently fail under the coverage job's parallelism.
pub struct ScanDedupSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the process-wide scan-dedup test lock, blocking until it is free.
///
/// Returns an inert guard (no lock held) when `DATABASE_URL` is unset or the
/// database is unreachable, mirroring [`try_pool`] so DB-free environments
/// still no-op cleanly. Call this as the first line of a scan-dedup DB test
/// and bind the result for the whole test body.
pub(crate) async fn scan_dedup_serial_lock() -> ScanDedupSerialGuard {
    ScanDedupSerialGuard {
        _conn: serial_lock_session(SCAN_DEDUP_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`reindex_serial_lock`] (#6404)
const REINDEX_TEST_LOCK_KEY: i64 = 0x5249_6404; // "RI" + issue #6404

/// Cross-process serialization guard for the full-reindex lease tests (#6404).
/// They contend for the one cluster-wide reindex lease, so under nextest's
/// process-per-test runs they have to take turns on a database lock
pub struct ReindexSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the reindex test lock, blocking until it is free. Inert without a
/// database, like [`scan_dedup_serial_lock`]
pub(crate) async fn reindex_serial_lock() -> ReindexSerialGuard {
    ReindexSerialGuard {
        _conn: serial_lock_session(REINDEX_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`blob_gc_serial_lock`] (#1660).
///
/// Distinct from [`SCAN_DEDUP_TEST_LOCK_KEY`] and from the application
/// advisory locks, so the blob-GC test cluster serializes only against
/// itself.
const BLOB_GC_TEST_LOCK_KEY: i64 = 0x424C_1660; // "BL" + issue #1660

/// Cross-process serialization guard for the DB-backed blob-GC tests (#1660).
///
/// The blob-GC service operates on the WHOLE database: `select_orphan_blobs`,
/// `select_pending_delete_blobs`, `prune_orphan_blob_refs` and the mark/sweep
/// loops are not scoped to a single repository. Under the coverage job's
/// process-per-test parallelism (`cargo nextest`), one test's apply-mode pass
/// would mark/sweep another test's freshly-seeded orphan blob, or prune a peer
/// test's still-referenced-but-untagged `manifest_blob_refs` row, before that
/// peer asserts on it. A Postgres *session* advisory lock — mirroring
/// [`scan_dedup_serial_lock`] — makes every blob-GC test contend for one key,
/// so only one runs its seed → GC → assert critical section at a time. The
/// lock releases when the guard drops (connection closes), including on panic.
pub struct BlobGcSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the process-wide blob-GC test lock, blocking until it is free.
///
/// Returns an inert guard (no lock held) when `DATABASE_URL` is unset or the
/// database is unreachable, mirroring [`try_pool`] so DB-free environments
/// still no-op cleanly. Call this as the first line of a DB-backed blob-GC
/// test and bind the result for the whole test body.
pub(crate) async fn blob_gc_serial_lock() -> BlobGcSerialGuard {
    BlobGcSerialGuard {
        _conn: serial_lock_session(BLOB_GC_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`oci_reindex_serial_lock`] (#3402).
///
/// Distinct from the other test lock keys and from the application advisory
/// locks, so the OCI-reindex test cluster serializes only against itself.
const OCI_REINDEX_TEST_LOCK_KEY: i64 = 0x4F43_3402; // "OC" + issue #3402

/// Cross-process serialization guard for the DB-backed OCI migration-reindex
/// tests (#3402).
///
/// Exactly the [`blob_gc_serial_lock`] shape, for exactly the same reason:
/// `oci_migration_reindex::run_repair` scans and mutates `oci_tags` and
/// `artifacts` **instance-wide** — its queries join `repositories` rather than
/// binding a repository id, because in production it legitimately repairs the
/// whole instance. Every test in the module calls it. Run concurrently against
/// one shared database, sibling A's `run_repair` registers or reconciles the
/// rows sibling B seeded before B asserts on them, so B sees
/// `orphan_tags_reconciled: 0` for an orphan that was already cleaned up. The
/// observable tell is that `candidates_scanned` varies run to run (2, 3, …) for
/// a test that seeds a fixed number of candidates.
///
/// Serializing the module is the fix that does not change production
/// behaviour. Scoping `run_repair` to one repository would make the test pass
/// by narrowing a repair job whose whole purpose is to be instance-wide.
///
/// The lock releases when the guard drops (connection closes), including on
/// panic.
pub struct OciReindexSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the process-wide OCI-reindex test lock, blocking until it is free.
///
/// Returns an inert guard (no lock held) when `DATABASE_URL` is unset or the
/// database is unreachable, mirroring [`try_pool`]. Call this as the first line
/// of a DB-backed `oci_migration_reindex` test and bind the result for the
/// whole test body.
pub(crate) async fn oci_reindex_serial_lock() -> OciReindexSerialGuard {
    OciReindexSerialGuard {
        _conn: serial_lock_session(OCI_REINDEX_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`totp_policy_serial_lock`] (#2805).
///
/// Distinct from the other test lock keys and from the application advisory
/// locks, so the 2FA-policy tests serialize only against themselves.
const TOTP_POLICY_TEST_LOCK_KEY: i64 = 0x5450_2805; // "TP" + issue #2805

/// Cross-process serialization guard for the DB-backed 2FA-policy tests
/// (#2805).
///
/// `security.totp_policy` is ONE row in `system_settings` shared by the whole
/// database, and the login/disable/admin paths all read it. Under the coverage
/// job's process-per-test parallelism (`cargo nextest`) one test's write would
/// be observed by another test's read. Mirrors [`scan_dedup_serial_lock`]:
/// every 2FA-policy test contends for one key, and the lock releases when the
/// guard drops (connection closes), including on panic.
pub struct TotpPolicySerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the process-wide 2FA-policy test lock, blocking until it is free.
///
/// Returns an inert guard (no lock held) when `DATABASE_URL` is unset or the
/// database is unreachable, mirroring [`try_pool`].
pub(crate) async fn totp_policy_serial_lock() -> TotpPolicySerialGuard {
    TotpPolicySerialGuard {
        _conn: serial_lock_session(TOTP_POLICY_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`token_policy_serial_lock`] (#3460).
///
/// Distinct from the other test lock keys so the API-token-expiry-policy
/// tests serialize only against themselves.
const TOKEN_POLICY_TEST_LOCK_KEY: i64 = 0x544b_3460; // "TK" + issue #3460

/// Cross-process serialization guard for the DB-backed API-token-expiry-policy
/// tests (#3460). `security.api_token_expiry_policy` is ONE row in
/// `system_settings` shared by the whole database, and every token mint reads
/// it, so one test's write would be observed by another test's mint under
/// `cargo nextest` process-per-test parallelism. Mirrors
/// [`totp_policy_serial_lock`].
pub struct TokenPolicySerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the process-wide token-expiry-policy test lock, blocking until it
/// is free. Returns an inert guard (no lock held) when `DATABASE_URL` is unset
/// or the database is unreachable, mirroring [`try_pool`].
pub(crate) async fn token_policy_serial_lock() -> TokenPolicySerialGuard {
    TokenPolicySerialGuard {
        _conn: serial_lock_session(TOKEN_POLICY_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`hidden_nav_items_serial_lock`] (#4574).
const HIDDEN_NAV_ITEMS_TEST_LOCK_KEY: i64 = 0x4e56_4574; // "NV" + issue #4574

/// Cross-process serialization guard for the DB-backed tests that write the
/// `ui.hidden_nav_items` row (#4574), or that compare it across reads (#5431). It is ONE row in `system_settings`
/// shared by the whole database, so two tests writing it under `cargo
/// nextest` process-per-test parallelism would read each other's values.
/// Mirrors [`token_policy_serial_lock`].
pub struct HiddenNavItemsSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the hidden-navigation-items test lock, blocking until it is free.
/// Returns an inert guard when the database is unreachable, mirroring
/// [`try_pool`].
pub(crate) async fn hidden_nav_items_serial_lock() -> HiddenNavItemsSerialGuard {
    HiddenNavItemsSerialGuard {
        _conn: serial_lock_session(HIDDEN_NAV_ITEMS_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`admin_settings_serial_lock`] (#5652).
const ADMIN_SETTINGS_TEST_LOCK_KEY: i64 = 0x4153_5652; // "AS" + issue #5652

/// Cross-process serialization guard for the DB-backed tests that write the
/// `POST /api/v1/admin/settings` rows (#5652): one row per key in
/// `system_settings`, shared by the whole database. Mirrors
/// [`hidden_nav_items_serial_lock`].
pub struct AdminSettingsSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the admin-settings test lock, blocking until it is free. Returns an
/// inert guard when the database is unreachable, mirroring [`try_pool`].
pub(crate) async fn admin_settings_serial_lock() -> AdminSettingsSerialGuard {
    AdminSettingsSerialGuard {
        _conn: serial_lock_session(ADMIN_SETTINGS_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`usage_ledger_serial_lock`] (#2992).
///
/// Distinct from the other test lock keys and from the application advisory
/// locks, so the usage-ledger test cluster serializes only against itself.
const USAGE_LEDGER_TEST_LOCK_KEY: i64 = 0x554C_2992; // "UL" + issue #2992

/// Cross-process serialization guard for the DB-backed usage-ledger tests
/// (#2992).
///
/// `reconcile_all_usage_ledgers` operates on the WHOLE database: it reads
/// every repository's live sums and then upserts the ledger row, so a
/// concurrently mutating peer test can have its ledger row overwritten with a
/// snapshot taken before its mutation committed (read-then-write race). The
/// migration-183 trigger tests assert exact per-step ledger values, so that
/// stale overwrite makes them flaky under `cargo nextest`'s process-per-test
/// parallelism. A Postgres *session* advisory lock — mirroring
/// [`scan_dedup_serial_lock`] — makes the global-reconcile test and the
/// exact-value trigger tests contend for one key. The lock releases when the
/// guard drops (connection closes), including on panic.
pub struct UsageLedgerSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the process-wide usage-ledger test lock, blocking until it is free.
///
/// Returns an inert guard (no lock held) when `DATABASE_URL` is unset or the
/// database is unreachable, mirroring [`try_pool`] so DB-free environments
/// still no-op cleanly. Call this as the first line of a DB-backed
/// usage-ledger test and bind the result for the whole test body.
pub(crate) async fn usage_ledger_serial_lock() -> UsageLedgerSerialGuard {
    UsageLedgerSerialGuard {
        _conn: serial_lock_session(USAGE_LEDGER_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`sso_provider_serial_lock`] (#2621).
///
/// Distinct from the other test lock keys and from the application advisory
/// locks, so the SSO-provider test cluster serializes only against itself.
const SSO_PROVIDER_TEST_LOCK_KEY: i64 = 0x5350_2621; // "SP" + issue #2621

/// Cross-process serialization guard for tests that seed *enabled* SSO
/// providers (#2621).
///
/// `AuthConfigService::list_enabled_providers` answers a WHOLE-database
/// question ("is any SSO provider enabled?") that both the local-login policy
/// gate and the public system-config affordance consult. Under `cargo
/// nextest`'s process-per-test parallelism, one test's freshly-seeded enabled
/// provider flips a peer test's "no SSO configured" baseline mid-assert. A
/// Postgres *session* advisory lock — mirroring [`scan_dedup_serial_lock`] —
/// makes every such test contend for one key, so only one runs its seed →
/// assert → cleanup critical section at a time. The lock releases when the
/// guard drops (connection closes), including on panic.
pub struct SsoProviderSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the process-wide SSO-provider test lock, blocking until it is free.
///
/// Returns an inert guard (no lock held) when `DATABASE_URL` is unset or the
/// database is unreachable, mirroring [`try_pool`] so DB-free environments
/// still no-op cleanly. Call this as the first line of any DB-backed test
/// that seeds or asserts on enabled SSO providers and bind the result for the
/// whole test body.
pub(crate) async fn sso_provider_serial_lock() -> SsoProviderSerialGuard {
    SsoProviderSerialGuard {
        _conn: serial_lock_session(SSO_PROVIDER_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`curation_global_serial_lock`] (#2947).
///
/// Distinct from the other test lock keys and from the application advisory
/// locks, so the global-curation-rule test cluster serializes only against
/// itself.
const CURATION_GLOBAL_TEST_LOCK_KEY: i64 = 0x4355_2947; // "CU" + issue #2947

/// Cross-process serialization guard for tests that seed *global* curation
/// rules (#2947).
///
/// A `scope = 'global'` rule (`staging_repo_id IS NULL`) is instance-wide
/// policy: `fetch_applicable_rules` unions it into EVERY repository's rule
/// set. Under `cargo nextest`'s process-per-test parallelism, one test's
/// freshly-seeded global rule can decide (first-applicable-wins) a peer
/// test's evaluation mid-assert. A Postgres *session* advisory lock —
/// mirroring [`scan_dedup_serial_lock`] — makes every such test contend for
/// one key, so only one runs its seed → evaluate → cleanup critical section
/// at a time. The lock releases when the guard drops (connection closes),
/// including on panic.
pub struct CurationGlobalSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the process-wide global-curation-rule test lock, blocking until it
/// is free.
///
/// Returns an inert guard (no lock held) when `DATABASE_URL` is unset or the
/// database is unreachable, mirroring [`try_pool`] so DB-free environments
/// still no-op cleanly. Call this as the first line of any DB-backed test
/// that seeds global curation rules and asserts on rule evaluation, and bind
/// the result for the whole test body.
pub(crate) async fn curation_global_serial_lock() -> CurationGlobalSerialGuard {
    CurationGlobalSerialGuard {
        _conn: serial_lock_session(CURATION_GLOBAL_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`path_stats_serial_lock`] (#2601).
///
/// Distinct from the other test lock keys and from the application advisory
/// locks (including the `hashtext('repository_path_storage_stats_rebuild')`
/// transaction lock the rebuild itself takes), so the path-stats test cluster
/// serializes only against itself.
const PATH_STATS_TEST_LOCK_KEY: i64 = 0x5053_2601; // "PS" + issue #2601

/// Cross-process serialization guard for the DB-backed path-stats tests
/// (#2601).
///
/// `StorageStatsService::recompute_path_stats` rebuilds the WHOLE
/// `repository_path_storage_stats` table (delete + reinsert in one
/// transaction), taking row locks across every repository's rows and FK
/// key-share locks on `repositories`. A peer test's `cleanup` (DELETE FROM
/// repositories, which cascades into the same stats rows) ordered against a
/// concurrent rebuild is a textbook two-table deadlock, and a repo deleted
/// between the rebuild's snapshot and its insert surfaces as an FK violation.
/// A Postgres *session* advisory lock — mirroring [`scan_dedup_serial_lock`]
/// — makes every path-stats test contend for one key, so only one runs its
/// seed → rebuild → assert → cleanup critical section at a time. The lock
/// releases when the guard drops (connection closes), including on panic.
pub struct PathStatsSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the process-wide path-stats test lock, blocking until it is free.
///
/// Returns an inert guard (no lock held) when `DATABASE_URL` is unset or the
/// database is unreachable, mirroring [`try_pool`] so DB-free environments
/// still no-op cleanly. Call this as the first line of a DB-backed path-stats
/// test and bind the result for the whole test body.
pub(crate) async fn path_stats_serial_lock() -> PathStatsSerialGuard {
    PathStatsSerialGuard {
        _conn: serial_lock_session(PATH_STATS_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`format_registry_serial_lock`] (#3157).
///
/// Distinct from the other test lock keys and from the application advisory
/// locks, so the format-registry test cluster serializes only against itself.
const FORMAT_REGISTRY_TEST_LOCK_KEY: i64 = 0x4652_3157; // "FR" + issue #3157

/// Cross-process serialization guard for the DB-backed core-format-registry
/// tests (#3157).
///
/// `WasmPluginService::sync_core_format_handlers` upserts EVERY compiled-in
/// handler row, so two of these tests running concurrently would each observe
/// the other's rows: the test that deletes a handler row to reproduce the
/// pre-fix state would see it reappear under a peer's sync, and the test that
/// asserts a WASM-owned row survives a sync would race the same statement.
/// A Postgres *session* advisory lock — mirroring [`scan_dedup_serial_lock`] —
/// makes every such test contend for one key, so only one runs its
/// arrange → sync → assert → restore critical section at a time. The lock
/// releases when the guard drops (connection closes), including on panic.
pub struct FormatRegistrySerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the process-wide format-registry test lock, blocking until it is
/// free.
///
/// Returns an inert guard (no lock held) when `DATABASE_URL` is unset or the
/// database is unreachable, mirroring [`try_pool`] so DB-free environments
/// still no-op cleanly. Call this as the first line of a DB-backed
/// format-registry test and bind the result for the whole test body.
pub(crate) async fn format_registry_serial_lock() -> FormatRegistrySerialGuard {
    FormatRegistrySerialGuard {
        _conn: serial_lock_session(FORMAT_REGISTRY_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`oci_blob_digest_serial_lock`] (#3529).
///
/// Distinct from the other test lock keys and from the application advisory
/// locks, so the OCI blob-digest test cluster serializes only against itself.
const OCI_BLOB_DIGEST_TEST_LOCK_KEY: i64 = 0x4244_3529; // "BD" + issue #3529

/// Cross-process serialization guard for DB-backed OCI upload tests that
/// commit a blob whose CONTENT another test also commits (#3529).
///
/// Until #3851, `oci_upload_cleanup_keys.storage_key` was `UNIQUE` across the
/// whole database and `blob_storage_key` is content-addressed, so two tests
/// pushing identical bytes registered the *same* cleanup-journal row. Rows are
/// now per (repository, key), which removes the cross-repository collision
/// described below; the lock is kept because tests pushing one digest also
/// share its storage object. Historically the second
/// `register_oci_upload_cleanup_key` hits `ON CONFLICT (storage_key)` and gets
/// the first test's row id back. Whichever push commits first deletes that row
/// inside its `oci_blobs` transaction (the #3187 guard) and then tears its
/// fixture down, dropping the `oci_blobs` row that was the slower push's only
/// proof a peer had won. The slower push then finds its journal row gone with
/// nothing referencing the key — which in production means a cleanup sweep
/// reaped it — and correctly refuses to publish, returning
/// `503 BLOB_UPLOAD_INVALID` "blob storage was being reclaimed concurrently".
/// A Postgres *session* advisory lock — mirroring [`scan_dedup_serial_lock`] —
/// makes every such test contend for one key, so only one runs its
/// push → assert → teardown critical section at a time. The lock releases when
/// the guard drops (connection closes), including on panic.
pub struct OciBlobDigestSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the process-wide OCI blob-digest test lock, blocking until it is
/// free.
///
/// Returns an inert guard (no lock held) when `DATABASE_URL` is unset or the
/// database is unreachable, mirroring [`try_pool`] so DB-free environments
/// still no-op cleanly. Call this as the first line of any DB-backed OCI
/// upload test that completes a blob under bytes a sibling test also
/// completes, and bind the result for the whole test body.
pub(crate) async fn oci_blob_digest_serial_lock() -> OciBlobDigestSerialGuard {
    OciBlobDigestSerialGuard {
        _conn: serial_lock_session(OCI_BLOB_DIGEST_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`device_expiry_serial_lock`] (#3461).
const DEVICE_EXPIRY_TEST_LOCK_KEY: i64 = 0x4456_3461; // "DV" + issue #3461

/// Cross-process serialization guard for the device-grant tests that expire
/// a session or run the expiry sweep (#3461).
///
/// The sweep deletes every expired `device_sessions` row, not just the
/// caller's, so under process-per-test parallelism one test's sweep could
/// delete a row another test had just expired and was about to poll
/// (turning its `expired_token` into `invalid_grant`). Tests that expire a
/// row or sweep take this lock for their whole body.
pub struct DeviceExpirySerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the device-expiry test lock, blocking until it is free. Inert
/// when no database is configured, like [`try_pool`].
pub(crate) async fn device_expiry_serial_lock() -> DeviceExpirySerialGuard {
    DeviceExpirySerialGuard {
        _conn: serial_lock_session(DEVICE_EXPIRY_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`sync_claim_recovery_serial_lock`] (#5671).
const SYNC_CLAIM_RECOVERY_TEST_LOCK_KEY: i64 = 0x5343_5671; // "SC" + issue #5671

/// Cross-process serialization guard for the tests that run the sync-task
/// claim recovery sweep, or need an unclaimed `in_progress` row of theirs to
/// survive one (#5671).
///
/// `recover_expired_sync_task_claims` resets every lapsed `in_progress` row in
/// the database, not just the caller's. Run concurrently, one test's sweep
/// resets a row another test has just seeded before that test's own sweep
/// runs, or holds the row's lock while the other test claims it, so the
/// claim's `SKIP LOCKED` passes over it. The `db-serial` nextest group keeps
/// them apart in CI; this lock also does under a single-process
/// `cargo test`. Tests take it for their whole body.
pub struct SyncClaimRecoverySerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the sync claim-recovery test lock, blocking until it is free.
/// Inert when no database is configured, like [`try_pool`].
pub(crate) async fn sync_claim_recovery_serial_lock() -> SyncClaimRecoverySerialGuard {
    SyncClaimRecoverySerialGuard {
        _conn: serial_lock_session(SYNC_CLAIM_RECOVERY_TEST_LOCK_KEY).await,
    }
}

/// Advisory-lock key for [`placeholder_sweep_serial_lock`] (#6648).
const PLACEHOLDER_SWEEP_TEST_LOCK_KEY: i64 = 0x5057_6648; // "PW" + issue #6648

/// Cross-process serialization guard for the proxy-cache placeholder sweep
/// tests (#6648). The sweep deletes the old placeholders of every repository,
/// so one test's sweep removes the rows another has just aged: the other then
/// counts none, or finds fewer than it left. Tests take it for their whole
/// body.
pub struct PlaceholderSweepSerialGuard {
    _conn: Option<sqlx::PgConnection>,
}

/// Acquire the placeholder sweep test lock, blocking until it is free.
/// Inert when no database is configured, like [`try_pool`].
pub(crate) async fn placeholder_sweep_serial_lock() -> PlaceholderSweepSerialGuard {
    PlaceholderSweepSerialGuard {
        _conn: serial_lock_session(PLACEHOLDER_SWEEP_TEST_LOCK_KEY).await,
    }
}

/// Refresh the materialized storage stats for a test, absorbing transient
/// cross-suite interference.
///
/// [`path_stats_serial_lock`] serializes the path-stats tests against each
/// other, but suites that do NOT take that lock still delete repositories
/// concurrently (their `cleanup`), which can deadlock against — or FK-abort —
/// a whole-table rebuild that has already snapshotted the deleted repo. Both
/// are transient orderings (the scheduler's answer in production is simply
/// the next tick), so the test helper retries a few times rather than letting
/// unrelated suite noise flake these assertions. `full` additionally runs the
/// repo-level persist (`recompute_all`), covering the #2601 chaining change.
pub(crate) async fn recompute_storage_stats_with_retry(pool: &PgPool, full: bool) {
    let service = crate::services::storage_stats_service::StorageStatsService::new(
        pool.clone(),
        "filesystem",
    );
    let mut last_err = None;
    for _ in 0..5 {
        let result = if full {
            service.recompute_all().await
        } else {
            service.recompute_path_stats().await
        };
        match result {
            Ok(()) => return,
            Err(e) => {
                last_err = Some(e);
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
    panic!("storage stats recompute kept failing after retries: {last_err:?}");
}

/// Build a lazily-connecting pool that never actually opens a connection
/// unless a query is issued. Useful for DB-free unit tests of code paths that
/// short-circuit before touching the database.
pub fn lazy_pool() -> PgPool {
    let url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://invalid:invalid@127.0.0.1:1/none".to_string());
    sqlx::postgres::PgPoolOptions::new()
        .connect_lazy(&url)
        .expect("lazy pool")
}

/// Turn the durable scan queue on, with no worker: jobs stay queued until a
/// test starts one with [`start_scan_worker`].
pub fn with_scan_queue(mut state: SharedState) -> SharedState {
    Arc::get_mut(&mut state)
        .expect("state not shared yet")
        .config
        .scan_queue_enabled = true;
    if let Some(scanner) = state.scanner_service.as_ref() {
        scanner.set_scan_queue_enabled(true);
    }
    state
}

/// Start a worker for `state`, which must already have the queue on. Hold the
/// guard for the test's duration (`db-serial`, as for [`with_scan_worker`]).
pub fn start_scan_worker(state: &SharedState) -> tokio_util::sync::DropGuard {
    assert!(state.config.scan_queue_enabled, "turn the queue on first");
    let shutdown = tokio_util::sync::CancellationToken::new();
    crate::services::scan_worker::spawn_scan_worker(state.clone(), shutdown.clone());
    shutdown.drop_guard()
}

/// Turn the durable scan queue on and run a worker for it. Hold the guard for the
/// test's duration. Tests using it belong in nextest's `db-serial` group: the
/// queue claim is unfiltered, so two workers would grade each other's jobs.
pub fn with_scan_worker(state: SharedState) -> (SharedState, tokio_util::sync::DropGuard) {
    let state = with_scan_queue(state);
    let shutdown = tokio_util::sync::CancellationToken::new();
    crate::services::scan_worker::spawn_scan_worker(state.clone(), shutdown.clone());
    (state, shutdown.drop_guard())
}

fn cfg(storage_path: &str) -> Config {
    Config {
        scan_worker_enabled: true,
        scan_queue_enabled: false,
        scan_worker_concurrency: None,
        scan_worker_trivy_adapter_url: None,
        scan_rescan_max_per_day: 0,
        database_url: std::env::var("DATABASE_URL").unwrap_or_default(),
        bind_address: "127.0.0.1:0".into(),
        log_level: "error".into(),
        environment: "development".into(),
        storage_backend: "filesystem".into(),
        storage_path: storage_path.into(),
        s3_bucket: None,
        backup_s3_bucket: None,
        gcs_bucket: None,
        s3_region: None,
        s3_endpoint: None,
        jwt_secret: "test-secret-at-least-32-bytes-long-for-testing".into(),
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
        openscap_profile: "standard".into(),
        opensearch_url: None,
        opensearch_username: None,
        opensearch_password: None,
        opensearch_allow_invalid_certs: false,
        opensearch_index_prefix: String::new(),
        scan_workspace_path: "/tmp/scan".into(),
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
        allow_local_admin_login: false,
        sso_disable_admin_break_glass: false,
        oidc_silent_sso_enabled: true,
        device_auth: Default::default(),
        proxy_upstream: Default::default(),
        totp_policy: None,
        api_token_expiry_policy: None,
        max_upload_size_bytes: 10_737_418_240,
        quotas: Default::default(),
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
        password_expiry_warning_days: vec![14, 7, 1],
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
        oci_virtual_negative_cache_ttl_ms: crate::config::DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
        npm_virtual_negative_cache_ttl_ms: crate::config::DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_TTL_MS,
        oci_virtual_negative_cache_max_entries:
            crate::config::DEFAULT_OCI_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
        npm_virtual_negative_cache_max_entries:
            crate::config::DEFAULT_NPM_VIRTUAL_NEGATIVE_CACHE_MAX_ENTRIES,
        smtp_host: None,
        smtp_port: 587,
        smtp_username: None,
        smtp_password: None,
        smtp_from_address: "noreply@test.local".to_string(),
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

pub fn build_state(pool: PgPool, storage_path: &str) -> SharedState {
    build_state_with(pool, storage_path, |_| {})
}

/// Like [`build_state`], but lets the caller adjust the test `Config` before
/// the state is built (e.g. toggling auth-policy flags such as
/// `allow_local_admin_login`).
pub fn build_state_with(
    pool: PgPool,
    storage_path: &str,
    mutate: impl FnOnce(&mut Config),
) -> SharedState {
    let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(
        crate::storage::filesystem::FilesystemStorage::new(storage_path),
    );
    // Production parity (#3368): the registry knows the global storage root,
    // so reserved bucket-root namespaces resolve there rather than under a
    // per-repository directory.
    let registry = Arc::new(
        crate::storage::StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        )
        .with_filesystem_bucket_root(storage_path),
    );
    let mut config = cfg(storage_path);
    mutate(&mut config);
    Arc::new(AppState::new(config, pool, storage, registry))
}

/// Minimal in-memory [`crate::storage::StorageBackend`] double for tests that
/// need a registered *cloud* backend (shared flat namespace) instead of the
/// per-repo-rooted filesystem storage `build_state` provides.
///
/// A missing key returns [`crate::error::AppError::NotFound`], which is the
/// #1016 contract every real backend honours and the variant handlers match on
/// to tell "object absent" from "backend broken". This double previously
/// returned a generic storage error whose *message* contained "not found", so
/// only the string-sniffing call sites saw a miss and the `Err(NotFound(_))`
/// arms were unreachable under test (#3463).
#[derive(Default)]
pub struct MemStorage {
    pub objects: std::sync::Mutex<std::collections::HashMap<String, Bytes>>,
    /// Count of `get` calls, so a test can assert how many storage round
    /// trips a handler actually made (#3463: a repair path that cannot
    /// succeed still costs a read, and "did it stop re-reading" is not
    /// observable from the response alone).
    pub gets: std::sync::atomic::AtomicUsize,
    /// When true the double advertises presigned-redirect capability, standing
    /// in for an S3/GCS backend with `S3_REDIRECT_DOWNLOADS=true`. Defaults to
    /// false so every existing `MemStorage` user keeps the streaming path.
    pub presign: bool,
}

impl MemStorage {
    /// Number of `get` calls observed so far.
    pub fn get_count(&self) -> usize {
        self.gets.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[async_trait::async_trait]
impl crate::storage::StorageBackend for MemStorage {
    async fn put(&self, key: &str, content: Bytes) -> crate::error::Result<()> {
        self.objects
            .lock()
            .unwrap()
            .insert(key.to_string(), content);
        Ok(())
    }

    async fn get(&self, key: &str) -> crate::error::Result<Bytes> {
        self.gets.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.objects
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .ok_or_else(|| crate::error::AppError::NotFound(format!("Key not found: {key}")))
    }

    async fn exists(&self, key: &str) -> crate::error::Result<bool> {
        Ok(self.objects.lock().unwrap().contains_key(key))
    }

    async fn delete(&self, key: &str) -> crate::error::Result<()> {
        self.objects.lock().unwrap().remove(key);
        Ok(())
    }

    async fn put_stream(
        &self,
        key: &str,
        stream: futures::stream::BoxStream<'static, crate::error::Result<Bytes>>,
    ) -> crate::error::Result<crate::storage::PutStreamResult> {
        crate::storage::buffered_put_stream_fallback(self, key, stream).await
    }

    /// Stands in for an S3/GCS/Azure backend, whose uploads stage on the
    /// backend instead of local scratch (#3916).
    fn supports_streamed_assembly(&self) -> bool {
        true
    }

    fn supports_redirect(&self) -> bool {
        self.presign
    }

    async fn get_presigned_url(
        &self,
        key: &str,
        expires_in: std::time::Duration,
    ) -> crate::error::Result<Option<crate::storage::PresignedUrl>> {
        if !self.presign {
            return Ok(None);
        }
        // Shaped like a real SigV4 URL — in particular the signature is bound
        // to a single HTTP method, which is the whole point of #3181. Tests
        // assert on the `X-Amz-` marker rather than parsing it.
        Ok(Some(crate::storage::PresignedUrl {
            url: format!(
                "https://signed.example.com/{key}?X-Amz-Algorithm=AWS4-HMAC-SHA256\
                 &X-Amz-Expires={}&X-Amz-Signature=deadbeef",
                expires_in.as_secs()
            ),
            expires_in,
            source: crate::storage::PresignedUrlSource::S3,
        }))
    }
}

/// Write-observing stand-in for a *cloud* backend: the shared flat namespace of
/// [`MemStorage`] plus a write counter and a toggle for
/// [`crate::storage::StorageBackend::exists_may_match_fallback_key`], which the
/// S3/GCS/Azure backends report when their `path_format` has an Artifactory
/// migration fallback.
///
/// Every path that deduplicates a content-addressed write must write anyway
/// when the toggle is on (#3530/#3837) — an `exists` hit there can be the
/// legacy fallback key rather than the canonical one — and must still skip the
/// write when it is off. [`Self::writes`] is what makes that observable.
#[derive(Default)]
pub struct FallbackProbeStorage {
    inner: MemStorage,
    fallback: bool,
    puts: std::sync::atomic::AtomicUsize,
    put_streams: std::sync::atomic::AtomicUsize,
}

impl FallbackProbeStorage {
    /// A backend that does (`fallback = true`) or does not advertise an
    /// Artifactory migration fallback key.
    pub fn new(fallback: bool) -> Self {
        Self {
            fallback,
            ..Default::default()
        }
    }

    /// Writes of an object itself, buffered (`put`) or streamed
    /// (`put_stream`).
    pub fn writes(&self) -> usize {
        use std::sync::atomic::Ordering;
        self.puts.load(Ordering::SeqCst) + self.put_streams.load(Ordering::SeqCst)
    }
}

#[async_trait::async_trait]
impl crate::storage::StorageBackend for FallbackProbeStorage {
    async fn put(&self, key: &str, content: Bytes) -> crate::error::Result<()> {
        self.puts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.put(key, content).await
    }
    async fn get(&self, key: &str) -> crate::error::Result<Bytes> {
        self.inner.get(key).await
    }
    async fn exists(&self, key: &str) -> crate::error::Result<bool> {
        self.inner.exists(key).await
    }
    async fn delete(&self, key: &str) -> crate::error::Result<()> {
        self.inner.delete(key).await
    }
    async fn put_stream(
        &self,
        key: &str,
        stream: futures::stream::BoxStream<'static, crate::error::Result<Bytes>>,
    ) -> crate::error::Result<crate::storage::PutStreamResult> {
        self.put_streams
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.inner.put_stream(key, stream).await
    }
    fn exists_may_match_fallback_key(&self) -> bool {
        self.fallback
    }
}

/// A cloud backend whose every read and write fails with one storage error:
/// the stand-in for an object store that is down or out of space (#5649,
/// #5650). `exists` answers "absent", so upload paths go on to write, which
/// is where a stopped or full store refuses them.
pub struct FailingStorage {
    message: String,
    fail_exists: bool,
    stages: bool,
}

impl FailingStorage {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            fail_exists: false,
            stages: false,
        }
    }

    /// `exists` fails with the same error too, as it does against a store
    /// that is down: the read paths that probe before they read (#5894).
    pub fn failing_exists(mut self) -> Self {
        self.fail_exists = true;
        self
    }

    /// An upload can still be staged on the store; only the write to its final
    /// key fails (#6972).
    pub fn staging_uploads(mut self) -> Self {
        self.stages = true;
        self
    }

    fn fail<T>(&self) -> crate::error::Result<T> {
        Err(crate::error::AppError::Storage(self.message.clone()))
    }
}

#[async_trait::async_trait]
impl crate::storage::StorageBackend for FailingStorage {
    async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
        self.fail()
    }
    async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
        self.fail()
    }
    async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
        if self.fail_exists {
            return self.fail();
        }
        Ok(false)
    }
    async fn delete(&self, _key: &str) -> crate::error::Result<()> {
        Ok(())
    }
    async fn copy(&self, _source: &str, _dest: &str) -> crate::error::Result<()> {
        self.fail()
    }
    async fn put_stream(
        &self,
        key: &str,
        stream: futures::stream::BoxStream<'static, crate::error::Result<Bytes>>,
    ) -> crate::error::Result<crate::storage::PutStreamResult> {
        if self.stages {
            let staged = MemStorage::default();
            return crate::storage::buffered_put_stream_fallback(&staged, key, stream).await;
        }
        self.fail()
    }
    fn supports_streamed_assembly(&self) -> bool {
        true
    }
    async fn health_check(&self) -> crate::error::Result<()> {
        self.fail()
    }
}

/// `state` with its registry replaced by one whose `"s3"` backend is a
/// [`FailingStorage`] failing with `message`, plus the repository moved onto
/// it. Every request against `repo_id` then reaches the failing store.
pub(crate) async fn route_repo_to_failing_storage(
    pool: &PgPool,
    state: &SharedState,
    repo_id: Uuid,
    message: &str,
) -> SharedState {
    route_repo_to_storage(pool, state, repo_id, FailingStorage::new(message)).await
}

/// [`route_repo_to_failing_storage`] with the failing backend given.
pub(crate) async fn route_repo_to_storage(
    pool: &PgPool,
    state: &SharedState,
    repo_id: Uuid,
    failing: FailingStorage,
) -> SharedState {
    sqlx::query("UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1")
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("move repository onto the failing backend");
    let failing: Arc<dyn crate::storage::StorageBackend> = Arc::new(failing);
    let mut backends: std::collections::HashMap<String, Arc<dyn crate::storage::StorageBackend>> =
        std::collections::HashMap::new();
    backends.insert("s3".to_string(), failing);
    let mut next = (**state).clone();
    next.storage_registry = Arc::new(crate::storage::StorageRegistry::new(
        backends,
        "s3".to_string(),
    ));
    Arc::new(next)
}

/// What MinIO answers a PUT into a bucket at its quota, as the S3 backend
/// tags and renders it (#5650): the XML names the bucket and carries the
/// request ids, none of which may reach a client.
pub fn minio_quota_exceeded_error() -> String {
    crate::storage::StorageFailure::Full.tag(
        "S3 request failed. caused by: Client error with status 400 Bad Request: \
         <?xml version=\"1.0\" encoding=\"UTF-8\"?><Error><Code>XMinioAdminBucketQuotaExceeded\
         </Code><Message>Bucket quota exceeded</Message><BucketName>ak-quota-bucket-5650\
         </BucketName><RequestId>187A0F1E2D3C4B5A</RequestId></Error>",
    )
}

/// What the S3 backend reports once its retry budget runs out against a
/// stopped MinIO (#5649).
pub fn minio_unreachable_error() -> String {
    crate::storage::StorageFailure::Unavailable.tag(
        "S3 connection refused. caused by: Error performing PUT <url> in 10.4s, after 6 \
         retries - HTTP error: error sending request: tcp connect error: connection refused",
    )
}

/// Assert a response body carries none of the backend text in
/// [`minio_quota_exceeded_error`] / [`minio_unreachable_error`].
pub fn assert_no_storage_backend_text(label: &str, body: &[u8]) {
    let body = String::from_utf8_lossy(body);
    for needle in [
        "XMinio",
        "<Error>",
        "<?xml",
        "ak-quota-bucket-5650",
        "187A0F1E2D3C4B5A",
        "caused by",
        "connection refused",
        crate::storage::StorageFailure::Full.marker(),
        crate::storage::StorageFailure::Unavailable.marker(),
    ] {
        assert!(
            !body.contains(needle),
            "{label}: response body must not carry backend text {needle:?}: {body}"
        );
    }
}

/// Like [`build_state`], but the registry carries an in-memory backend
/// registered under `backend_name` (e.g. `"s3"`), simulating a shared cloud
/// namespace. Returns the state plus the backing [`MemStorage`] so tests can
/// assert exactly which physical keys were written (#2624).
pub fn build_state_with_cloud(pool: PgPool, backend_name: &str) -> (SharedState, Arc<MemStorage>) {
    build_cloud_state(pool, backend_name, /* presign = */ false)
}

/// Like [`build_state_with_cloud`], but the in-memory backend advertises
/// presigned-redirect capability AND `presigned_downloads_enabled` is on —
/// i.e. the S3-with-`S3_REDIRECT_DOWNLOADS=true` deployment shape of #1555 /
/// #1945. Used by the #3181 HEAD regression coverage, which needs a router
/// whose GETs really do 302 so the HEAD assertion is not vacuous.
pub fn build_state_with_presigning_cloud(
    pool: PgPool,
    backend_name: &str,
) -> (SharedState, Arc<MemStorage>) {
    build_cloud_state(pool, backend_name, /* presign = */ true)
}

/// Like [`build_state_with_cloud`], with `proxy` as the proxy service (an
/// upstream sync, e.g. a Remote MCP registry's, on a shared cloud
/// namespace; #5660).
pub fn build_state_with_cloud_and_proxy(
    pool: PgPool,
    backend_name: &str,
    proxy: Arc<crate::services::proxy_service::ProxyService>,
) -> (SharedState, Arc<MemStorage>) {
    let (state, mem) = build_cloud_state(pool, backend_name, false);
    let mut state = Arc::try_unwrap(state).unwrap_or_else(|_| unreachable!("fresh state"));
    state.set_proxy_service(proxy);
    (Arc::new(state), mem)
}

/// A presigning cloud state (as [`build_state_with_presigning_cloud`]) with
/// `proxy` as the proxy service and the test `Config` adjusted by `mutate`
/// before the state, and so its transfer meter, is built (#6035).
pub fn build_presigning_cloud_state_with_proxy(
    pool: PgPool,
    backend_name: &str,
    proxy: Arc<crate::services::proxy_service::ProxyService>,
    mutate: impl FnOnce(&mut Config),
) -> (SharedState, Arc<MemStorage>) {
    let (state, mem) = build_cloud_state_with(pool, backend_name, true, mutate);
    let mut state = Arc::try_unwrap(state).unwrap_or_else(|_| unreachable!("fresh state"));
    state.set_proxy_service(proxy);
    (Arc::new(state), mem)
}

fn build_cloud_state(
    pool: PgPool,
    backend_name: &str,
    presign: bool,
) -> (SharedState, Arc<MemStorage>) {
    build_cloud_state_with(pool, backend_name, presign, |_| {})
}

fn build_cloud_state_with(
    pool: PgPool,
    backend_name: &str,
    presign: bool,
    mutate: impl FnOnce(&mut Config),
) -> (SharedState, Arc<MemStorage>) {
    let mem = Arc::new(MemStorage {
        presign,
        ..Default::default()
    });
    let mut backends: std::collections::HashMap<String, Arc<dyn crate::storage::StorageBackend>> =
        std::collections::HashMap::new();
    backends.insert(backend_name.to_string(), mem.clone());
    let registry = Arc::new(crate::storage::StorageRegistry::new(
        backends,
        backend_name.to_string(),
    ));
    let storage: Arc<dyn crate::storage::StorageBackend> = mem.clone();
    let mut config = cfg("/tmp/ak-cloud-test-unused");
    config.presigned_downloads_enabled = presign;
    mutate(&mut config);
    let state = Arc::new(AppState::new(config, pool, storage, registry));
    (state, mem)
}

/// What one format's #5662 cloud-key regression test drives: how to publish
/// the same object into a hosted repository and fetch it back, and the key
/// prefix its objects are written under.
pub struct CloudPublishCase<'a> {
    /// `repository_format` enum value of the hosted repositories.
    pub format: &'a str,
    /// Storage-key prefix of the format's objects (`"chef"` for
    /// `chef/{name}/...`); new objects on a cloud backend must land under
    /// `{key_prefix}/{repository_id}/`.
    pub key_prefix: &'a str,
    /// The format's router (`super::router()`).
    pub router: fn() -> Router<SharedState>,
    /// The publish requests for one repository key, sent in order; each must
    /// answer a 2xx.
    pub publish: &'a dyn Fn(&str) -> Vec<Request<Body>>,
    /// The download request for one repository key; it must answer 200 with
    /// [`Self::expected`].
    pub download: &'a dyn Fn(&str) -> Request<Body>,
    /// The bytes the download serves.
    pub expected: &'a [u8],
}

/// A hosted `format` repository on the in-memory `s3` backend of
/// [`build_state_with_cloud`], with `user_id` granted developer access.
pub(crate) async fn create_cloud_repo(
    pool: &PgPool,
    format: &str,
    user_id: Uuid,
) -> (Uuid, String, PathBuf) {
    let (repo_id, repo_key, dir) = create_repo(pool, "local", format).await;
    sqlx::query("UPDATE repositories SET storage_backend = 's3', storage_path = key WHERE id = $1")
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("set cloud backend");
    grant_repo_access(pool, repo_id, user_id).await;
    (repo_id, repo_key, dir)
}

/// #5662: the same object publishes into two hosted repositories of one
/// format on a shared cloud namespace, each repository serves its own copy
/// from a `{key_prefix}/{repository_id}/...` key, nothing is written to the
/// legacy flat key, and an object whose row records the legacy flat key (the
/// layout before the fix) still serves. Before the fix the second
/// repository's publish answered 409 "already owned by another repository;
/// refusing cross-repository overwrite".
///
/// The legacy case is simulated on the first repository after both
/// publishes: its scoped objects move to the flat key the row then records,
/// exactly the shape a pre-fix publish left, and the download must still
/// answer the same bytes.
pub(crate) async fn assert_cloud_publish_is_repo_scoped(case: CloudPublishCase<'_>) {
    let Some(pool) = try_pool().await else {
        return;
    };
    let (user_id, username) = create_user(&pool).await;
    let auth = make_auth(user_id, &username);
    let (state, mem) = build_state_with_cloud(pool.clone(), "s3");
    let app = || router_with_auth((case.router)(), state.clone(), auth.clone());
    let mut repos = Vec::new();
    for _ in 0..2 {
        repos.push(create_cloud_repo(&pool, case.format, user_id).await);
    }
    let row_keys = |repo_id: Uuid| {
        let pool = pool.clone();
        async move {
            sqlx::query_scalar::<_, String>(
                "SELECT storage_key FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
            )
            .bind(repo_id)
            .fetch_all(&pool)
            .await
            .expect("row keys")
        }
    };

    let mut outcomes = Vec::new();
    for (repo_id, repo_key, _) in &repos {
        let mut published = Vec::new();
        for req in (case.publish)(repo_key) {
            published.push(send(app(), req).await);
        }
        let fetched = send(app(), (case.download)(repo_key)).await;
        outcomes.push((*repo_id, published, fetched, row_keys(*repo_id).await));
    }
    let objects: Vec<String> = mem.objects.lock().unwrap().keys().cloned().collect();

    // Rewrite the first repository's objects to the legacy flat layout.
    let (legacy_id, legacy_key, _) = &repos[0];
    let scoped_prefix = format!("{}/{legacy_id}/", case.key_prefix);
    for key in row_keys(*legacy_id).await {
        let Some(rest) = key.strip_prefix(&scoped_prefix) else {
            continue;
        };
        let flat = format!("{}/{rest}", case.key_prefix);
        let bytes = mem.objects.lock().unwrap().remove(&key);
        if let Some(bytes) = bytes {
            mem.objects.lock().unwrap().insert(flat.clone(), bytes);
        }
        sqlx::query(
            "UPDATE artifacts SET storage_key = $1 WHERE repository_id = $2 AND storage_key = $3",
        )
        .bind(&flat)
        .bind(legacy_id)
        .bind(&key)
        .execute(&pool)
        .await
        .expect("move row to the legacy key");
    }
    let legacy_fetch = send(app(), (case.download)(legacy_key)).await;
    let legacy_rows = row_keys(*legacy_id).await;

    for (repo_id, _, dir) in &repos {
        cleanup_member_repo(&pool, *repo_id, dir).await;
    }
    cleanup_user(&pool, user_id).await;

    let format = case.format;
    // The symptom first: on main the second repository's publish is the 409.
    for (repo_id, published, fetched, _) in &outcomes {
        for (status, body) in published {
            assert!(
                status.is_success(),
                "{format}: publish into repository {repo_id} must be accepted, got {status}: {}",
                String::from_utf8_lossy(body)
            );
        }
        assert_eq!(
            fetched.0,
            StatusCode::OK,
            "{format}: download from {repo_id}: {}",
            String::from_utf8_lossy(&fetched.1)
        );
        assert_eq!(
            &fetched.1[..],
            case.expected,
            "{format}: bytes from {repo_id}"
        );
    }
    for (repo_id, _, _, keys) in outcomes {
        let scoped = format!("{}/{repo_id}/", case.key_prefix);
        let own: Vec<&String> = keys.iter().filter(|k| k.starts_with(&scoped)).collect();
        assert!(!own.is_empty(), "{format}: no row under {scoped}: {keys:?}");
        for key in own {
            assert!(objects.contains(key), "{format}: {key} must be written");
        }
    }
    let ids: Vec<String> = repos.iter().map(|(id, _, _)| id.to_string()).collect();
    for key in &objects {
        if let Some(rest) = key.strip_prefix(&format!("{}/", case.key_prefix)) {
            assert!(
                ids.iter().any(|id| rest.starts_with(&format!("{id}/"))),
                "{format}: {key} is not repository-scoped; nothing may be written to \
                 the legacy flat key on a cloud backend"
            );
        }
    }
    assert!(
        legacy_rows
            .iter()
            .any(|k| !k.contains(&legacy_id.to_string())),
        "{format}: the fixture must have moved a row to the legacy key: {legacy_rows:?}"
    );
    assert_eq!(
        legacy_fetch.0,
        StatusCode::OK,
        "{format}: an object on the legacy flat key must still download: {}",
        String::from_utf8_lossy(&legacy_fetch.1)
    );
    assert_eq!(&legacy_fetch.1[..], case.expected, "{format}: legacy bytes");
}

pub(crate) async fn create_user(pool: &PgPool) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let username = format!("ph-test-u-{}", id);
    sqlx::query(
        r#"
        INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active)
        VALUES ($1, $2, $3, 'unused', 'local', false, true)
        "#,
    )
    .bind(id)
    .bind(&username)
    .bind(format!("{}@test.local", username))
    .execute(pool)
    .await
    .expect("create user");
    (id, username)
}

/// Like [`create_user`], but the row is `is_service_account = true`. Shared
/// so DB-backed tests that need a service-account principal (e.g. the
/// #2826 permission-name hydration tests, and any legacy-grant test that
/// needs a `principal_type = 'user'` row naming a service account) don't
/// each hand-roll the same INSERT.
pub(crate) async fn create_service_account(pool: &PgPool) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let username = format!("ph-test-sa-{}", id);
    sqlx::query(
        r#"
        INSERT INTO users
            (id, username, email, password_hash, auth_provider,
             is_admin, is_active, is_service_account)
        VALUES ($1, $2, $3, 'unused', 'local', false, true, true)
        "#,
    )
    .bind(id)
    .bind(&username)
    .bind(format!("{}@test.local", username))
    .execute(pool)
    .await
    .expect("create service account");
    (id, username)
}

/// Insert a bare `groups` row (id + name only). Shared by DB-backed tests
/// that need a group principal but not the full `GroupService` create flow.
pub(crate) async fn create_group(pool: &PgPool) -> (Uuid, String) {
    let id = Uuid::new_v4();
    let name = format!("ph-test-group-{}", id);
    sqlx::query("INSERT INTO groups (id, name) VALUES ($1, $2)")
        .bind(id)
        .bind(&name)
        .execute(pool)
        .await
        .expect("create group");
    (id, name)
}

/// Insert a repository row of the given type and format. `format` must be
/// a valid `repository_format` enum value (e.g. "ansible", "helm", "rpm").
pub(crate) async fn create_repo(
    pool: &PgPool,
    repo_type: &str,
    format: &str,
) -> (Uuid, String, PathBuf) {
    let id = Uuid::new_v4();
    let key = format!("ph-test-{}-{}", format, id);
    let storage_dir = std::env::temp_dir().join(format!("ph-test-{}", id));
    std::fs::create_dir_all(&storage_dir).expect("create storage dir");
    let upstream: Option<&str> = if repo_type == "remote" {
        Some("https://upstream.example.test")
    } else {
        None
    };
    let sql = format!(
        "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, upstream_url) \
         VALUES ($1, $2, $3, $4, '{}'::repository_type, '{}'::repository_format, $5)",
        repo_type, format
    );
    sqlx::query(sqlx::AssertSqlSafe(&*sql))
        .bind(id)
        .bind(&key)
        .bind(&key)
        .bind(&*storage_dir.to_string_lossy())
        .bind(upstream)
        .execute(pool)
        .await
        .expect("create repo");
    (id, key, storage_dir)
}

/// Mint a genuine `kind: "proxy"` origin document (#4050 / #4152).
///
/// A `proxy` origin can only be produced by the migration-227
/// `artifacts_origin_fill` trigger deriving it from a `remote` repository
/// row. No production path inserts an `artifacts` row into a remote repo —
/// proxy fetches populate `proxy_cache_artifacts` instead (#1280) — so a
/// test-only insert is the sanctioned way to obtain one; the document it
/// yields is exactly what a legacy pre-#1280 leftover row, or migration
/// 228's backfill of one, carries. The scaffolding repository is removed
/// before returning: only the document survives.
pub(crate) async fn mint_proxy_origin(pool: &PgPool) -> serde_json::Value {
    let (repo_id, _key, dir) = create_repo(pool, "remote", "generic").await;
    let origin: Option<serde_json::Value> = sqlx::query_scalar(
        "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
         content_type, storage_key) \
         VALUES ($1, 'mint/1.0/mint.bin', 'mint.bin', 1, repeat('0', 64), \
                 'application/octet-stream', $2) RETURNING origin",
    )
    .bind(repo_id)
    .bind(format!("mint/{repo_id}"))
    .fetch_one(pool)
    .await
    .expect("mint a proxy origin");
    let doc = origin.expect("the fill trigger stamps an origin on every insert");
    let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
        .bind(repo_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(repo_id)
        .execute(pool)
        .await;
    let _ = std::fs::remove_dir_all(&dir);
    doc
}

/// The `origin` document recorded on the live artifact at `path` in `repo`.
/// Panics when the row is missing or carries no origin — since migration 229
/// validated the `artifacts_origin_recorded` CHECK, neither can happen.
pub(crate) async fn origin_at(pool: &PgPool, repo: Uuid, path: &str) -> serde_json::Value {
    let origin: Option<serde_json::Value> = sqlx::query_scalar(
        "SELECT origin FROM artifacts \
         WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
    )
    .bind(repo)
    .bind(path)
    .fetch_one(pool)
    .await
    .expect("read the artifact's origin");
    origin.expect("every artifact must carry a recorded origin")
}

/// Mark a repository public.
///
/// `create_repo` leaves `is_public` at its `false` default, so a repository it
/// creates is PRIVATE. Since #3323 a virtual repo resolves only the members the
/// CALLER may read directly, which means a fixture that links a `create_repo`
/// member and then probes ANONYMOUSLY resolves nothing — correctly.
///
/// Use this in fixtures whose subject is the virtual AGGREGATION rather than
/// the authorization, so the anonymous probe stays valid. When the fixture
/// probes with a caller, prefer [`grant_repo_access`] instead: it keeps the
/// member private and exercises the full read predicate rather than the
/// public-repository short-circuit.
pub(crate) async fn publish_repo(pool: &PgPool, repo_id: Uuid) {
    sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
        .bind(repo_id)
        .execute(pool)
        .await
        .expect("publish repo");
}

pub fn make_auth(user_id: Uuid, username: &str) -> AuthExtension {
    AuthExtension {
        user_id,
        username: username.to_string(),
        email: format!("{}@test.local", username),
        is_admin: false,
        is_api_token: false,
        is_service_account: false,
        scopes: None,
        allowed_repo_ids: crate::models::access_scope::AccessScope::Admin,
        iat_ms: None,
    }
}

/// Wrap any Router<SharedState> in `with_state` + auth-injection layer.
pub fn router_with_auth(
    router: Router<SharedState>,
    state: SharedState,
    auth: AuthExtension,
) -> Router {
    router
        .with_state(state)
        .layer(Extension::<Option<AuthExtension>>(Some(auth)))
}

pub fn router_anon(router: Router<SharedState>, state: SharedState) -> Router {
    router
        .with_state(state)
        .layer(Extension::<Option<AuthExtension>>(None))
}

/// Like [`router_with_auth`] but also injects the **non-Option**
/// `Extension<AuthExtension>`, exactly as the production `auth_middleware`
/// does (it inserts both `Some(ext)` and `ext`). Handlers that extract
/// `Extension<AuthExtension>` directly (e.g. the admin-gated peer-label
/// handlers) require this raw copy to be present, otherwise the extractor
/// fails with a 500 before the in-handler authorization check ever runs.
pub fn router_with_auth_ext(
    router: Router<SharedState>,
    state: SharedState,
    auth: AuthExtension,
) -> Router {
    router
        .with_state(state)
        .layer(Extension::<AuthExtension>(auth.clone()))
        .layer(Extension::<Option<AuthExtension>>(Some(auth)))
}

/// Put the production `client_ip_context_middleware` in front of `app` with
/// no trusted proxies and `XFF_TRUSTED_FOR_AUTHZ` off (#4681 defaults), so
/// the request's resolved client IP is the TCP peer set by
/// [`request_from_peer`]. Used by the audit client-IP tests (#4762).
pub fn with_client_ip_middleware(app: Router) -> Router {
    app.layer(axum::middleware::from_fn_with_state(
        Arc::new(crate::api::middleware::client_ip::ClientIpConfig {
            trusted_proxies: Vec::new(),
            xff_trusted_for_authz: false,
        }),
        crate::api::middleware::client_ip::client_ip_context_middleware,
    ))
}

/// A JSON `POST` to `uri` arriving from TCP peer `peer`, carrying a spoofed
/// `X-Forwarded-For` the untrusted-peer resolution must ignore.
pub fn request_from_peer(uri: &str, body: serde_json::Value, peer: &str) -> Request<Body> {
    let mut req = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json")
        .header("X-Forwarded-For", "192.0.2.1")
        .body(Body::from(body.to_string()))
        .expect("build request");
    req.extensions_mut().insert(axum::extract::ConnectInfo(
        peer.parse::<std::net::SocketAddr>()
            .expect("peer socket address"),
    ));
    req
}

/// Poll for the (fire-and-forget) audit row of `action` on `resource_id` and
/// return its `ip_address`. `None` when no row appeared; `Some(None)` when the
/// row was written without a client IP.
pub(crate) async fn audit_row_ip(
    pool: &PgPool,
    action: &str,
    resource_id: Uuid,
) -> Option<Option<String>> {
    for _ in 0..40 {
        let row: Option<Option<String>> = sqlx::query_scalar(
            "SELECT ip_address FROM audit_log WHERE action = $1 AND resource_id = $2 \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(action)
        .bind(resource_id)
        .fetch_optional(pool)
        .await
        .expect("read audit row");
        if row.is_some() {
            return row;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    None
}

/// Register a peer instance via the real `PeerInstanceService` and return its
/// id. `name_prefix` namespaces the generated peer name so concurrent suites do
/// not collide (e.g. "probe", "labels-authz", "map-err"). Centralizes the
/// `register(RegisterPeerInstanceRequest { .. })` boilerplate shared by every
/// DB-backed peer test module.
pub(crate) async fn register_test_peer(pool: &PgPool, name_prefix: &str, tag: &str) -> Uuid {
    use crate::services::peer_instance_service::{
        PeerInstanceService, RegisterPeerInstanceRequest,
    };
    let svc = PeerInstanceService::new(pool.clone());
    let id = Uuid::new_v4();
    svc.register(RegisterPeerInstanceRequest {
        name: format!("{}-{}-{}", name_prefix, tag, &id.to_string()[..8]),
        endpoint_url: "https://peer.example.test".to_string(),
        region: Some("us-east".to_string()),
        cache_size_bytes: 1024,
        sync_filter: None,
        api_key: "k".to_string(),
    })
    .await
    .expect("register peer")
    .id
}

pub(crate) async fn send(app: Router, req: Request<Body>) -> (StatusCode, Bytes) {
    let resp = app.oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let body = to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .expect("body");
    (status, body)
}

/// Like [`send`], but also returns the response headers.
///
/// Body buffering is sanctioned here rather than at the call site: the
/// module-level `disallowed_methods` exemption above covers test scaffolding,
/// so a header-asserting test does not have to punch its own hole in the
/// streaming lint (#1608).
pub(crate) async fn send_with_headers(
    app: Router,
    req: Request<Body>,
) -> (StatusCode, Bytes, axum::http::HeaderMap) {
    let resp = app.oneshot(req).await.expect("oneshot");
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .expect("body");
    (status, body, headers)
}

/// Grant `user_id` the `developer` role scoped to `repo_id`. Handler smoke
/// tests use this for an ordinary read/write repository member; owner-specific
/// tests should grant the `repository-owner` role explicitly.
pub(crate) async fn grant_repo_access(pool: &PgPool, repo_id: Uuid, user_id: Uuid) {
    grant_repo_role(pool, repo_id, user_id, "developer").await;
}

/// Grant `user_id` the built-in role `role` (e.g. `reader`, `developer`,
/// `repository-owner`) scoped to `repo_id`. Cleaned up by [`cleanup`].
pub(crate) async fn grant_repo_role(pool: &PgPool, repo_id: Uuid, user_id: Uuid, role: &str) {
    sqlx::query(
        "INSERT INTO role_assignments (user_id, role_id, repository_id) \
         SELECT $1, r.id, $2 FROM roles r WHERE r.name = $3 \
         ON CONFLICT (user_id, role_id, repository_id) DO NOTHING",
    )
    .bind(user_id)
    .bind(repo_id)
    .bind(role)
    .execute(pool)
    .await
    .unwrap_or_else(|e| panic!("grant {role} role: {e}"));
}

/// Like [`make_auth`] but for a GLOBAL admin (`is_admin = true`). Used by
/// handler tests that must pass an admin-only gate (#2321 G3/G4/G5) to reach
/// the downstream validation/update/not-found logic they cover.
pub fn admin_auth(user_id: Uuid, username: &str) -> AuthExtension {
    AuthExtension {
        is_admin: true,
        ..make_auth(user_id, username)
    }
}

/// Grant `user_id` the fine-grained `repository:admin` action on `repo_id`
/// (a `permissions` rule, distinct from the `role_assignments` membership row
/// `grant_repo_access` inserts). Repo-admin-gated handlers (`set_cache_ttl`,
/// `invalidate_cache`) require this for non-admins; the smoke tests that assert
/// a successful admin-tier call grant it here. Cleaned up by `cleanup`.
pub(crate) async fn grant_repo_admin(pool: &PgPool, repo_id: Uuid, user_id: Uuid) {
    grant_permission(pool, "user", user_id, "repository", repo_id, &["admin"]).await;
}

/// Insert a fine-grained `permissions` rule granting `user_id` exactly the
/// listed `actions` on `repo_id` (e.g. `["read", "write", "delete"]`).
///
/// This drives the #817/#2321 fine-grained gate (`has_any_rules_for_target` +
/// `check_permission`), which is DISTINCT from `grant_repo_access` (a
/// `role_assignments` membership row). Once any `permissions` rule exists for a
/// repository, the per-action check on the write/delete handlers stops falling
/// through, so a destructive test that expects success must grant the exact
/// action it exercises. Rows are cleaned up by `cleanup` (which deletes all
/// `permissions WHERE target_id = repo_id`).
pub(crate) async fn grant_repo_actions(
    pool: &PgPool,
    repo_id: Uuid,
    user_id: Uuid,
    actions: &[&str],
) {
    grant_permission(pool, "user", user_id, "repository", repo_id, actions).await;
}

/// Insert a fine-grained `permissions` row for an arbitrary
/// `(principal_type, principal_id, target_type, target_id)` pair and return
/// its id. The general form behind [`grant_repo_admin`] and
/// [`grant_repo_actions`] (both `principal_type = "user"`,
/// `target_type = "repository"` specializations); use this directly for
/// group/service-account principals or non-repository targets (e.g. the
/// #2826 permission-name hydration tests). Rows are cleaned up by
/// [`cleanup`]'s `target_id = repo_id` delete when the target is a
/// repository; other targets need their own teardown.
pub(crate) async fn grant_permission(
    pool: &PgPool,
    principal_type: &str,
    principal_id: Uuid,
    target_type: &str,
    target_id: Uuid,
    actions: &[&str],
) -> Uuid {
    let actions: Vec<String> = actions.iter().map(|s| s.to_string()).collect();
    sqlx::query_scalar(
        "INSERT INTO permissions \
         (principal_type, principal_id, target_type, target_id, actions) \
         VALUES ($1, $2, $3, $4, $5) \
         RETURNING id",
    )
    .bind(principal_type)
    .bind(principal_id)
    .bind(target_type)
    .bind(target_id)
    .bind(&actions)
    .fetch_one(pool)
    .await
    .expect("insert permission rule")
}

/// A new administrator and a login token of theirs, for a step only an
/// administrator may take. The caller removes the user with [`cleanup_user`].
pub(crate) async fn admin_bearer(pool: &PgPool, state: &SharedState) -> (Uuid, String) {
    let (id, _) = create_user(pool).await;
    sqlx::query(
        "UPDATE users SET is_admin = true, \
                password_changed_at = NOW() - INTERVAL '60 seconds', \
                privileges_changed_at = NOW() - INTERVAL '60 seconds' WHERE id = $1",
    )
    .bind(id)
    .execute(pool)
    .await
    .expect("make the user an administrator");
    let bearer = bearer_for(state, id).await;
    (id, bearer)
}

/// Mint a `Bearer <jwt>` authorization header for `user_id` using the same
/// `AuthService` the handlers validate against (the state's DB + config). Shared
/// so authz tests that need a SECOND authenticated identity don't copy-paste the
/// user-row SELECT + token mint (keeps the jscpd dedup gate green).
pub(crate) async fn bearer_for(state: &SharedState, user_id: Uuid) -> String {
    let auth_service = crate::services::auth_service::AuthService::new(
        state.db.clone(),
        Arc::new(state.config.clone()),
    );
    let user = sqlx::query_as::<_, User>(
        r#"SELECT id, username, email, password_hash, display_name, auth_provider,
                  external_id, is_admin, is_active, is_service_account, must_change_password,
                  totp_secret, totp_enabled, totp_backup_codes, totp_verified_at,
                  failed_login_attempts, locked_until, last_failed_login_at,
                  password_changed_at, last_login_at, created_at, updated_at
           FROM users WHERE id = $1"#,
    )
    .bind(user_id)
    .fetch_one(&state.db)
    .await
    .expect("fetch user for bearer");
    format!(
        "Bearer {}",
        auth_service
            .generate_session_tokens(&user)
            .expect("mint bearer token")
            .access_token
    )
}

/// Recursively find the largest file (in bytes) under `dir`, or 0 if none.
fn dir_max_file_size(dir: &std::path::Path) -> u64 {
    let mut max = 0u64;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            max = max.max(dir_max_file_size(&path));
        } else if let Ok(meta) = std::fs::metadata(&path) {
            max = max.max(meta.len());
        }
    }
    max
}

/// Poll `dir` until a file of at least `min_size` bytes appears (the committed
/// proxy-cache blob) or a bounded timeout elapses. The streaming write-back tee
/// commits the cache asynchronously after the response body drains, so tests
/// that assert a WARM second request must wait for the commit deterministically
/// instead of racing it (#2192 / #1608 Phase 4c).
pub(crate) async fn wait_for_cached_blob(dir: &std::path::Path, min_size: u64) {
    for _ in 0..200 {
        if dir_max_file_size(dir) >= min_size {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// True when `dir` holds a committed proxy-cache entry of at least
/// `min_size` bytes: a `{base}__content__` object of that size whose
/// matching `{base}__cache_meta__.json` sidecar exists.
pub fn committed_cache_entry_exists(dir: &std::path::Path, min_size: u64) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if committed_cache_entry_exists(&path, min_size) {
                return true;
            }
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(base) = name.strip_suffix("__content__") else {
            continue;
        };
        if std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0) < min_size {
            continue;
        }
        if path
            .with_file_name(format!("{base}__cache_meta__.json"))
            .exists()
        {
            return true;
        }
    }
    false
}

/// Poll `dir` until the proxy streaming write-back has fully COMMITTED a
/// cache entry of at least `min_size` bytes, or panic after ~60s. The budget
/// must absorb worst-case parallel-run latency: the tee's ETag pin and
/// sidecar write sit behind the same runtime and DB pool as every other
/// concurrent test, and pool acquire alone is allowed 30s. A ~10s budget
/// expired spuriously at 16 coverage test threads.
///
/// The tee (`ProxyService::tee_stream`) commits in three ordered steps:
/// content object (`{base}__content__`), storage-ETag pin (a backend HEAD),
/// then the metadata sidecar (`{base}__cache_meta__.json`) — and only the
/// sidecar makes the next lookup a cache HIT. [`wait_for_cached_blob`]'s
/// size-only condition becomes true at step one, so warm-cache tests gating
/// on it race the sidecar write and observe a second upstream fetch under
/// parallel test load. This waits for the matching sidecar as well — the
/// same commit marker the production hit path requires.
pub(crate) async fn wait_for_cache_commit(dir: &std::path::Path, min_size: u64) {
    for _ in 0..2400 {
        if committed_cache_entry_exists(dir, min_size) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!(
        "proxy cache never committed (content + __cache_meta__.json sidecar) under {}",
        dir.display()
    );
}

/// Drop a wiremock [`MockServer`](wiremock::MockServer) from a task that may
/// have just spent its whole Tokio coop budget.
///
/// `MockServer`'s `Drop` runs `futures::executor::block_on(self.verify())`,
/// which takes a Tokio `RwLock`, on the test's own runtime thread. That lock
/// charges the coop budget. A test whose last poll spent all 128 units gets
/// `Pending` from it even though the lock is free, and the wake-up is deferred
/// to the runtime, which cannot run because `block_on` has parked its thread.
/// The test then hangs forever at 0% CPU: no timer can fire and no panic is
/// raised.
///
/// Reading a body from the warm proxy cache spends one unit per 64 KiB when
/// each `spawn_blocking` read has finished by the time it is polled, which a
/// CPU-saturated machine makes possible, so a body of about 8 MiB or more can
/// land the budget on exactly zero. Yielding first ends the poll, and the next
/// one starts with a fresh budget. Use this instead of `drop(server)` after
/// reading such a body.
pub(crate) async fn drop_mock_server(server: wiremock::MockServer) {
    tokio::task::yield_now().await;
    drop(server);
}

/// #5322: mount a counting upstream for `path` on `server`. A `HEAD` is
/// answered with `headers` and a `Content-Length` of `body` (no body), a `GET`
/// with `headers` and `body`. Each mock expects exactly ONE request, verified
/// when `server` is dropped, so a test that sends a HEAD and two GETs proves
/// the body left the upstream once and the HEAD was answered by a HEAD.
pub(crate) async fn mount_head_and_get_once(
    server: &wiremock::MockServer,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) {
    use wiremock::matchers::{method, path as wm_path};
    use wiremock::{Mock, ResponseTemplate};

    let mut head =
        ResponseTemplate::new(200).insert_header("content-length", body.len().to_string().as_str());
    let mut get = ResponseTemplate::new(200).set_body_bytes(body.to_vec());
    for (name, value) in headers {
        head = head.insert_header(*name, *value);
        get = get.insert_header(*name, *value);
    }
    Mock::given(method("HEAD"))
        .and(wm_path(path))
        .respond_with(head)
        .expect(1)
        .named("upstream HEAD")
        .mount(server)
        .await;
    Mock::given(method("GET"))
        .and(wm_path(path))
        .respond_with(get)
        .expect(1)
        .named("upstream GET of the body")
        .mount(server)
        .await;
}

/// #5322: the `hf_hub_download` request shape against a cold Remote: `HEAD
/// uri`, then `GET uri`, then (once the proxy cache has committed the body)
/// `GET uri` again. Returns the three `(status, body, headers)` answers.
/// `app` builds a fresh router per request, as `oneshot` consumes it.
pub(crate) async fn cold_head_then_two_gets(
    app: impl Fn() -> Router,
    uri: &str,
    cache_dir: &std::path::Path,
    body_len: u64,
) -> [(StatusCode, Bytes, axum::http::HeaderMap); 3] {
    let head_answer = send_with_headers(app(), head(uri.to_string())).await;
    let cold_get = send_with_headers(app(), get(uri.to_string())).await;
    wait_for_cache_commit(cache_dir, body_len).await;
    let warm_get = send_with_headers(app(), get(uri.to_string())).await;
    [head_answer, cold_get, warm_get]
}

/// #5343: the cold-`HEAD` contract for a format handler that streams a Remote
/// download itself rather than through `try_remote_or_virtual_download`.
///
/// `server` must already carry the format's own upstream documents (an index,
/// a packument, a checksum sidecar: whatever the handler resolves first),
/// unconstrained. This mounts the counting pair for `upstream_path` (one
/// `HEAD`, one body `GET`, see [`mount_head_and_get_once`]), points the
/// fixture's Remote at `server`, and sends `HEAD uri`, `GET uri` and, once the
/// cache has committed, `GET uri` again through `router` (with the fixture
/// user's auth when `with_auth`).
///
/// Asserts the HEAD is a 200 with no body that advertises the GET's
/// `Content-Length`, that both GETs serve `body`, and (the claim under test)
/// that the upstream saw exactly one `HEAD` and one `GET` of the body.
/// Returns the HEAD's headers for the format's own header assertions.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn assert_cold_head_fetches_body_once(
    fx: Fixture,
    server: wiremock::MockServer,
    router: fn() -> Router<SharedState>,
    with_auth: bool,
    upstream_path: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> axum::http::HeaderMap {
    mount_head_and_get_once(&server, upstream_path, headers, body).await;
    let (state, cache) = rewire_remote_proxy(&fx, &server.uri()).await;
    let auth = make_auth(fx.user_id, &fx.username);
    let app = || {
        if with_auth {
            router_with_auth(router(), state.clone(), auth.clone())
        } else {
            router_anon(router(), state.clone())
        }
    };
    let [head_answer, cold, warm] =
        cold_head_then_two_gets(app, uri, cache.path(), body.len() as u64).await;
    fx.teardown().await;

    assert_eq!(head_answer.0, StatusCode::OK, "HEAD {uri}");
    assert!(head_answer.1.is_empty(), "HEAD {uri} must have no body");
    let size = body.len().to_string();
    assert_eq!(
        head_answer
            .2
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok()),
        Some(size.as_str()),
        "HEAD {uri} must advertise the GET's Content-Length"
    );
    for (which, answer) in [("cold", &cold), ("warm", &warm)] {
        assert_eq!(answer.0, StatusCode::OK, "{which} GET {uri}");
        assert!(answer.1[..] == body[..], "{which} GET {uri} body");
    }
    // The upstream request log, for a readable failure: before #5343 a cold
    // HEAD opened a body GET whose dropped stream cached nothing, so the
    // upstream saw no HEAD and two GETs of the body.
    let seen: Vec<String> = server
        .received_requests()
        .await
        .unwrap_or_default()
        .iter()
        .filter(|r| r.url.path() == upstream_path)
        .map(|r| r.method.to_string())
        .collect();
    assert_eq!(
        seen,
        ["HEAD", "GET"],
        "cold HEAD then GET of {uri} must reach the upstream as one HEAD and one body GET"
    );
    drop_mock_server(server).await;
    head_answer.2
}

/// Floor for "this proxy-cache entry was written as IMMUTABLE".
///
/// `Mutability::write_ttl_secs` stamps an immutable entry with ~10 years and a
/// mutable one with `MUTABLE_DEFAULT_TTL_SECS` (300 s) or a per-repo override,
/// so anything above a year is unambiguously the immutable arm. Tests assert
/// against this rather than the exact sentinel so a future change to the
/// "effectively forever" constant does not have to touch every call site.
pub const IMMUTABLE_TTL_FLOOR_SECS: i64 = 365 * 24 * 3600;

/// `expires_at - cached_at` of a proxy-cache sidecar, in seconds.
///
/// This is the TTL the fetch actually WROTE, which is the only thing that
/// settles a cache-classification bug: `cache_classifier::classify` is a pure
/// function that is typically already correct when the bug is that nobody
/// called it with the repository's real format (#3459, #3556). A test that
/// asserts on `classify()` passes with the bug fully intact.
pub fn proxy_sidecar_ttl_secs(sidecar: &std::path::Path) -> i64 {
    let raw = std::fs::read(sidecar)
        .unwrap_or_else(|e| panic!("sidecar {} must exist: {e}", sidecar.display()));
    let v: serde_json::Value = serde_json::from_slice(&raw).expect("sidecar JSON");
    let cached_at =
        chrono::DateTime::parse_from_rfc3339(v["cached_at"].as_str().expect("cached_at"))
            .expect("cached_at rfc3339");
    let expires_at =
        chrono::DateTime::parse_from_rfc3339(v["expires_at"].as_str().expect("expires_at"))
            .expect("expires_at rfc3339");
    (expires_at - cached_at).num_seconds()
}

/// Bounded wait for a proxy-cache sidecar to appear. Presence is polled, never
/// asserted: for a TTL regression test BOTH the fixed and the pre-fix code
/// write this sidecar (they differ only in its TTL), so a revert must fail on
/// the claim under test rather than on the barrier.
pub(crate) async fn await_proxy_sidecar(sidecar: &std::path::Path) {
    for _ in 0..200 {
        if sidecar.exists() {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// Path of the filesystem proxy-cache sidecar for `repo_key` + `cache_path`
/// under a storage root, i.e. what [`proxy_sidecar_ttl_secs`] reads.
pub fn proxy_sidecar_path(
    storage_dir: &std::path::Path,
    repo_key: &str,
    cache_path: &str,
) -> PathBuf {
    storage_dir.join(format!(
        "proxy-cache/{repo_key}/{cache_path}/__cache_meta__.json"
    ))
}

/// Read the TTL a proxy fetch wrote for `cache_path`, waiting for the
/// streaming tee to commit the sidecar first.
pub(crate) async fn written_proxy_ttl_secs(
    storage_dir: &std::path::Path,
    repo_key: &str,
    cache_path: &str,
) -> i64 {
    let sidecar = proxy_sidecar_path(storage_dir, repo_key, cache_path);
    await_proxy_sidecar(&sidecar).await;
    proxy_sidecar_ttl_secs(&sidecar)
}

/// Attach a Maven GAV-grouped `files[]` metadata document to the artifact at
/// `parent_key`, listing one row-less companion under the JSON key spelling
/// `json_key_name` (`"storageKey"` is what the legacy #418-era upload handler
/// wrote; `"storage_key"` is the hand-repair fallback, #2706).
///
/// The entry shape mirrors the production fixture in
/// `test_expand_maven_secondary_files_emits_each_file`. Shared by the
/// repository-delete and GC flat-object guard tests (#3156) so the two do not
/// carry independent copies of the same seed.
pub(crate) async fn attach_maven_files_metadata(
    pool: &PgPool,
    parent_key: &str,
    json_key_name: &str,
    companion_key: &str,
) {
    sqlx::query(
        "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
         SELECT id, 'maven', jsonb_build_object('files', $2::jsonb) \
         FROM artifacts WHERE storage_key = $1",
    )
    .bind(parent_key)
    .bind(serde_json::json!([{
        "path": "com/example/demo/1.0.0/demo-1.0.0.pom",
        "extension": "pom",
        json_key_name: companion_key,
        "sizeBytes": 200,
        "sha256": "pom-sha",
    }]))
    .execute(pool)
    .await
    .expect("attach maven files[] metadata");
}

pub(crate) async fn cleanup(pool: &PgPool, repo_id: Uuid, user_id: Uuid) {
    let _ = sqlx::query("DELETE FROM role_assignments WHERE repository_id = $1")
        .bind(repo_id)
        .execute(pool)
        .await;
    // Fine-grained rules (`grant_repo_admin` / `grant_repo_actions`) are
    // polymorphic on (target_type, target_id) with no FK cascade from
    // `repositories`, so remove them explicitly to keep the fixture self-cleaning.
    let _ =
        sqlx::query("DELETE FROM permissions WHERE target_type = 'repository' AND target_id = $1")
            .bind(repo_id)
            .execute(pool)
            .await;
    let _ = sqlx::query(
        "DELETE FROM artifact_metadata WHERE artifact_id IN \
         (SELECT id FROM artifacts WHERE repository_id = $1)",
    )
    .bind(repo_id)
    .execute(pool)
    .await;
    let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
        .bind(repo_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
        .bind(repo_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await;
}

/// Link `member_id` into virtual repository `virtual_id`'s member set at
/// `priority`. Shared by the virtual-member authorization tests (#3324) so
/// each format module does not hand-roll the same INSERT.
pub(crate) async fn link_virtual_member(
    pool: &PgPool,
    virtual_id: Uuid,
    member_id: Uuid,
    priority: i32,
) {
    sqlx::query(
        "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
         VALUES ($1, $2, $3)",
    )
    .bind(virtual_id)
    .bind(member_id)
    .bind(priority)
    .execute(pool)
    .await
    .expect("link virtual member");
}

/// Drop a member repository created by [`create_repo`] for a virtual-repo
/// test, along with everything the test seeded under it (membership rows,
/// grants, artifacts + their metadata) and its storage directory. Shared by
/// the virtual-member authorization tests (#3324).
pub(crate) async fn cleanup_member_repo(pool: &PgPool, member_id: Uuid, dir: &std::path::Path) {
    for sql in [
        "DELETE FROM virtual_repo_members WHERE member_repo_id = $1",
        "DELETE FROM role_assignments WHERE repository_id = $1",
        "DELETE FROM artifact_metadata WHERE artifact_id IN \
         (SELECT id FROM artifacts WHERE repository_id = $1)",
        "DELETE FROM artifacts WHERE repository_id = $1",
        "DELETE FROM repositories WHERE id = $1",
    ] {
        let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(member_id)
            .execute(pool)
            .await;
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// How a Remote created by [`limited_remote`] refuses fetches by its own
/// upstream limits (#6400, #6589).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoteLimit {
    /// No limit: the Remote answers whatever its upstream answers.
    None,
    /// `max_object_bytes` of 16: any real upstream body is refused with
    /// `502 UPSTREAM_OBJECT_TOO_LARGE`.
    TooLarge,
    /// `bytes_per_day` of 1, already spent today: every fetch that would
    /// contact the upstream is refused with `429 UPSTREAM_BUDGET_EXCEEDED`.
    BudgetSpent,
}

/// A public Remote of `format` on `upstream_url` under `limit`, for the
/// virtual-walk limit-refusal tests (#6589). Clean it up with
/// [`cleanup_member_repo`].
pub(crate) async fn limited_remote(
    pool: &PgPool,
    format: &str,
    upstream_url: &str,
    limit: RemoteLimit,
) -> (Uuid, String, PathBuf) {
    let (id, key, dir) = create_repo(pool, "remote", format).await;
    sqlx::query("UPDATE repositories SET upstream_url = $1, is_public = true WHERE id = $2")
        .bind(upstream_url)
        .bind(id)
        .execute(pool)
        .await
        .expect("configure remote");
    let limits = crate::services::upstream_limits::RemoteUpstreamLimits {
        max_object_bytes: (limit == RemoteLimit::TooLarge).then_some(16),
        bytes_per_day: (limit == RemoteLimit::BudgetSpent).then_some(1),
    };
    crate::services::upstream_limits::save_limits(pool, id, limits)
        .await
        .expect("save upstream limits");
    if limit == RemoteLimit::BudgetSpent {
        sqlx::query(
            "INSERT INTO remote_upstream_usage (repository_id, day, bytes) \
             VALUES ($1, (NOW() AT TIME ZONE 'UTC')::date, 4096) \
             ON CONFLICT (repository_id) DO UPDATE SET bytes = 4096, day = EXCLUDED.day",
        )
        .bind(id)
        .execute(pool)
        .await
        .expect("spend the budget");
    }
    (id, key, dir)
}

/// Count `audit_log` rows for a given resource id + action string.
///
/// Shared by the auth-event audit trail tests (#386 / #1617 Phase 1) across
/// the `profile`, `totp`, and `users` handler modules so the identical
/// count-query is defined once rather than copy-pasted into each DB-backed
/// test module (keeps the jscpd duplication gate green).
pub(crate) async fn audit_count(pool: &PgPool, resource_id: Uuid, action: &str) -> i64 {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM audit_log WHERE resource_id = $1 AND action = $2",
    )
    .bind(resource_id)
    .bind(action)
    .fetch_one(pool)
    .await
    .expect("audit_log count query")
}

/// Run `probe` every 20 ms until `done` accepts its result or a 10s budget is
/// exhausted, returning the last result. The budget is generous because a
/// loaded CI runner can take well over a second to drain several spawned
/// writes (#5882, #5922); a passing test returns as soon as they land.
async fn poll_until<T, F, Fut>(mut probe: F, done: impl Fn(&T) -> bool) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let last = probe().await;
        if done(&last) || tokio::time::Instant::now() >= deadline {
            return last;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Poll [`audit_count`] until it reaches `expected` (or the [`poll_until`]
/// budget is exhausted), returning the last observed value.
///
/// Since #2522 the fire-and-forget audit emitters (`audit_fire_and_forget`)
/// SPAWN their INSERT instead of awaiting it, so a test that acts and then reads
/// the audit trail must tolerate the detached task's async timing. Use this for
/// the "an event was emitted" (count reaches N) assertions; a subsequent
/// "not emitted" (count stays 0) assertion can then read [`audit_count`]
/// directly, since the spawned writes for this resource have already drained.
pub(crate) async fn audit_count_eventually(
    pool: &PgPool,
    resource_id: Uuid,
    action: &str,
    expected: i64,
) -> i64 {
    poll_until(
        || audit_count(pool, resource_id, action),
        |n| *n >= expected,
    )
    .await
}

/// The newest `audit_log` row recorded for `(resource_id, action)` (#4710).
#[derive(Debug)]
pub struct AuditRow {
    pub user_id: Option<Uuid>,
    pub resource_type: String,
    pub details: serde_json::Value,
}

/// The newest `audit_log` row with this `resource_id` and `action`, if any.
pub(crate) async fn audit_row(pool: &PgPool, resource_id: Uuid, action: &str) -> Option<AuditRow> {
    let row: Option<(Option<Uuid>, String, Option<serde_json::Value>)> = sqlx::query_as(
        "SELECT user_id, resource_type, details FROM audit_log \
         WHERE resource_id = $1 AND action = $2 ORDER BY created_at DESC LIMIT 1",
    )
    .bind(resource_id)
    .bind(action)
    .fetch_optional(pool)
    .await
    .expect("audit_log row query");
    row.map(|(user_id, resource_type, details)| AuditRow {
        user_id,
        resource_type,
        details: details.unwrap_or(serde_json::Value::Null),
    })
}

/// Poll [`audit_row`] (within the [`poll_until`] budget) for the newest
/// `audit_log` row with this `resource_id` and `action`, panicking when none
/// appears. The handler-level audit tests use it to assert the actor, target
/// and `details` a fire-and-forget emitter recorded. Read it BEFORE deleting
/// the acting user: `audit_log.user_id` is `ON DELETE SET NULL`.
pub(crate) async fn audit_row_eventually(
    pool: &PgPool,
    resource_id: Uuid,
    action: &str,
) -> AuditRow {
    poll_until(|| audit_row(pool, resource_id, action), Option::is_some)
        .await
        .unwrap_or_else(|| panic!("no {action} audit row for resource {resource_id}"))
}

/// Count `download_statistics` rows for `artifact_id`.
pub(crate) async fn download_count(pool: &PgPool, artifact_id: Uuid) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM download_statistics WHERE artifact_id = $1")
        .bind(artifact_id)
        .fetch_one(pool)
        .await
        .expect("download_statistics count query")
}

/// Poll [`download_count`] until it reaches `expected` (or the [`poll_until`]
/// budget is exhausted), returning the last observed value.
///
/// Since #2522 `record_download` SPAWNS the `download_statistics` INSERT off the
/// synchronous download hot path, so a test that serves a body and then reads
/// the count must tolerate the detached write's async timing.
pub(crate) async fn download_count_eventually(
    pool: &PgPool,
    artifact_id: Uuid,
    expected: i64,
) -> i64 {
    poll_until(|| download_count(pool, artifact_id), |n| *n >= expected).await
}

/// Delete a test user plus the auth-related rows the audit/2FA test modules
/// create for it (audit_log, refresh/pending jti, password history). Shared
/// teardown so the identical cleanup block isn't copy-pasted across the #386
/// audit test modules (jscpd dedup).
pub(crate) async fn cleanup_user(pool: &PgPool, user_id: Uuid) {
    let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
        .bind(user_id)
        .execute(pool)
        .await;
    for table in ["refresh_token_jti", "totp_pending_jti", "password_history"] {
        let _ = sqlx::query(sqlx::AssertSqlSafe(&*format!(
            "DELETE FROM {table} WHERE user_id = $1"
        )))
        .bind(user_id)
        .execute(pool)
        .await;
    }
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(user_id)
        .execute(pool)
        .await;
}

/// A TOTP-enrolled test user plus everything the enable/disable/verify handler
/// tests need: the loaded [`User`] model, the raw secret bytes for generating
/// live codes, the base32 secret, and the storage-backed [`SharedState`].
pub struct TotpUserFixture {
    pub user: User,
    pub secret_bytes: Vec<u8>,
    pub secret_b32: String,
    pub state: SharedState,
    pub storage_dir: PathBuf,
}

/// Seed a fresh `totp_enabled` user with the given backup-code hashes and
/// return a [`TotpUserFixture`]. Centralizes the seed + `User` literal so the
/// TOTP handler test modules (verify-hardening #1819/#1820/#1822 and the #386
/// audit-trail tests) share one definition instead of copy-pasting it (jscpd
/// dedup). `password_hash` is seeded to the sentinel `"unused"`; tests that
/// exercise the password-verify path (e.g. `disable_totp`) overwrite it with a
/// real bcrypt hash.
pub(crate) async fn create_totp_user(pool: &PgPool, backup_hashes: &[String]) -> TotpUserFixture {
    let (user_id, username) = create_user(pool).await;
    let secret = totp_rs::Secret::generate_secret();
    let secret_b32 = secret.to_encoded().to_string();
    let secret_bytes = secret.to_bytes().expect("secret bytes");
    let backup_json = serde_json::to_string(backup_hashes).expect("serialize backup");
    sqlx::query(
        "UPDATE users SET totp_secret = $1, totp_enabled = true, totp_backup_codes = $2 \
         WHERE id = $3",
    )
    .bind(&secret_b32)
    .bind(&backup_json)
    .bind(user_id)
    .execute(pool)
    .await
    .expect("enable totp");
    let storage_dir = std::env::temp_dir().join(format!("totp-fixture-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&storage_dir).expect("create storage dir");
    let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
    let user = User {
        id: user_id,
        username,
        email: format!("{user_id}@test.local"),
        password_hash: Some("unused".to_string()),
        display_name: None,
        auth_provider: crate::models::user::AuthProvider::Local,
        external_id: None,
        is_admin: false,
        is_active: true,
        is_service_account: false,
        must_change_password: false,
        totp_secret: Some(secret_b32.clone()),
        totp_enabled: true,
        totp_backup_codes: Some(backup_json),
        totp_verified_at: None,
        failed_login_attempts: 0,
        locked_until: None,
        last_failed_login_at: None,
        password_changed_at: chrono::Utc::now(),
        last_login_at: None,
        created_at: chrono::Utc::now(),
        updated_at: chrono::Utc::now(),
    };
    TotpUserFixture {
        user,
        secret_bytes,
        secret_b32,
        state,
        storage_dir,
    }
}

/// Build a `Basic <base64(user:pass)>` header value.
pub fn basic_auth(user: &str, pass: &str) -> String {
    use base64::Engine;
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", user, pass));
    format!("Basic {}", encoded)
}

/// Build a `RepoInfo` shaped for handler tests. `repo_type` is the
/// stringified repository_type ("local", "remote", "virtual").
pub fn make_repo_info(
    repo_id: Uuid,
    repo_key: &str,
    storage_dir: &std::path::Path,
    repo_type: &str,
    upstream_url: Option<&str>,
) -> crate::api::handlers::proxy_helpers::RepoInfo {
    crate::api::handlers::proxy_helpers::RepoInfo {
        id: repo_id,
        key: repo_key.to_string(),
        storage_path: storage_dir.to_string_lossy().into_owned(),
        storage_backend: "filesystem".to_string(),
        repo_type: repo_type.to_string(),
        format: "generic".to_string(),
        upstream_url: upstream_url.map(|s| s.to_string()),
        promotion_only: false,
        age_gate_enabled: false,
        age_gate_min_age_days: 7,
        age_gate_mode: "upstream_publish_time".to_string(),
        curation_enabled: false,
        curation_default_action: "allow".to_string(),
    }
}

/// Seed a single artifact: write `content` to `storage_key` and insert
/// an `artifacts` row at `path`. Returns the inserted artifact id.
///
/// Centralizes the put+insert pattern shared by every handler smoke test.
/// The row's checksum is the placeholder `test-seed`; use
/// [`seed_artifact_with_checksum`] when the test matches on the digest.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn seed_artifact(
    state: &SharedState,
    pool: &PgPool,
    repo: &crate::api::handlers::proxy_helpers::RepoInfo,
    storage_key: &str,
    path: &str,
    name: &str,
    version: &str,
    content_type: &str,
    content: Bytes,
    uploaded_by: Uuid,
) -> Uuid {
    seed_artifact_with_checksum(
        state,
        pool,
        repo,
        storage_key,
        path,
        name,
        version,
        content_type,
        content,
        uploaded_by,
        "test-seed",
    )
    .await
}

/// [`seed_artifact`] with an explicit `checksum_sha256` for the row, for
/// tests whose behaviour depends on the stored digest (e.g. presence checks).
#[allow(clippy::too_many_arguments)]
pub(crate) async fn seed_artifact_with_checksum(
    state: &SharedState,
    pool: &PgPool,
    repo: &crate::api::handlers::proxy_helpers::RepoInfo,
    storage_key: &str,
    path: &str,
    name: &str,
    version: &str,
    content_type: &str,
    content: Bytes,
    uploaded_by: Uuid,
    checksum_sha256: &str,
) -> Uuid {
    crate::api::handlers::proxy_helpers::put_artifact_bytes(
        state,
        repo,
        storage_key,
        content.clone(),
    )
    .await
    .expect("seed put_artifact_bytes");
    crate::api::handlers::proxy_helpers::insert_artifact(
        pool,
        crate::api::handlers::proxy_helpers::NewArtifact {
            repository_id: repo.id,
            path,
            name,
            version,
            size_bytes: content.len() as i64,
            checksum_sha256,
            content_type,
            storage_key,
            uploaded_by,
        },
    )
    .await
    .expect("seed insert_artifact")
}

/// Seed a hosted artifact in `fx`'s repository whose row records the SHA-256
/// (and length) of `recorded` while its stored object holds `stored`, for the
/// serve-time verification tests (#4323, #4989). Give `stored` the length of
/// `recorded` so only the digest differs.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn seed_corrupt_artifact(
    fx: &Fixture,
    path: &str,
    name: &str,
    version: &str,
    content_type: &str,
    recorded: &[u8],
    stored: &'static [u8],
) -> Uuid {
    use sha2::Digest as _;
    assert_eq!(
        recorded.len(),
        stored.len(),
        "only the digest should differ"
    );
    seed_artifact_with_checksum(
        &fx.state,
        &fx.pool,
        &fx.repo_info("local", None),
        &format!("corrupt-4989/{}", Uuid::new_v4()),
        path,
        name,
        version,
        content_type,
        Bytes::from_static(stored),
        fx.user_id,
        &hex::encode(sha2::Sha256::digest(recorded)),
    )
    .await
}

/// Assert that a serve answered the stored-object integrity refusal: `502`
/// with the `STORED_OBJECT_INTEGRITY` code and none of the object (#4323).
pub fn assert_integrity_refusal(status: StatusCode, body: &[u8], stored: &[u8]) {
    let text = String::from_utf8_lossy(body);
    assert_eq!(status, StatusCode::BAD_GATEWAY, "{text}");
    assert!(
        text.contains(crate::storage::verify::STORED_OBJECT_INTEGRITY_CODE),
        "{text}"
    );
    assert!(
        !body.windows(stored.len()).any(|w| w == stored),
        "the corrupt bytes must not be served: {text}"
    );
}

/// Build a GET request with no body. Centralizes the
/// `Request::builder().method("GET").uri(...).body(empty)` boilerplate.
pub fn get(uri: String) -> Request<Body> {
    Request::builder()
        .method("GET")
        .uri(uri)
        .body(Body::empty())
        .expect("build GET request")
}

/// Build a HEAD request.
///
/// Note that a router registering only `get(..)` still answers HEAD by running
/// the GET handler, so this exercises the same handler code the GET does — the
/// distinction lives in `DownloadContext::is_head` (#3181).
pub fn head(uri: String) -> Request<Body> {
    Request::builder()
        .method("HEAD")
        .uri(uri)
        .body(Body::empty())
        .expect("build HEAD request")
}

/// Build a POST request with the given body and content-type header.
pub fn post(uri: String, content_type: &str, body: Bytes) -> Request<Body> {
    Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", content_type)
        .body(Body::from(body))
        .expect("build POST request")
}

/// Build a PUT request with raw body bytes.
pub fn put(uri: String, body: Bytes) -> Request<Body> {
    Request::builder()
        .method("PUT")
        .uri(uri)
        .body(Body::from(body))
        .expect("build PUT request")
}

/// Build a PUT request carrying a JSON body (sets `content-type` so the
/// `Json` extractor accepts it; the raw [`put`] helper omits it, which yields
/// a 415 for handlers that extract `Json<_>`).
pub fn put_json(uri: String, body: Bytes) -> Request<Body> {
    Request::builder()
        .method("PUT")
        .uri(uri)
        .header("content-type", "application/json")
        .body(Body::from(body))
        .expect("build PUT JSON request")
}

/// One `packages` catalog row as the #3659 publish-registration tests read it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogRow {
    pub version: String,
    pub description: Option<String>,
    /// Versions recorded for this package.
    pub versions: Vec<String>,
}

/// Read the catalog row a native publish is expected to have written for
/// `(repository, name)`, or `None` when the handler registered nothing (#3659).
///
/// Shared by the per-format publish tests so they all assert the same shape:
/// one `packages` row keyed on the format's own coordinates, with a
/// `package_versions` row per published version.
pub(crate) async fn catalog_row(pool: &PgPool, repo_id: Uuid, name: &str) -> Option<CatalogRow> {
    let row: Option<(Uuid, String, Option<String>)> = sqlx::query_as(
        "SELECT id, version, description FROM packages WHERE repository_id = $1 AND name = $2",
    )
    .bind(repo_id)
    .bind(name)
    .fetch_optional(pool)
    .await
    .expect("read packages row");

    let (package_id, version, description) = row?;

    let versions: Vec<String> = sqlx::query_scalar(
        "SELECT version FROM package_versions WHERE package_id = $1 ORDER BY version",
    )
    .bind(package_id)
    .fetch_all(pool)
    .await
    .expect("read package_versions rows");

    Some(CatalogRow {
        version,
        description,
        versions,
    })
}

/// #4725: subscribe a fresh push peer to `repo_id` and return its id.
///
/// The peer's row cascades to `peer_repo_subscriptions` and `sync_tasks` on
/// delete, so tests must delete it — [`delete_push_peer`] — before
/// `fx.teardown()` or the repository delete trips the subscription FK.
pub(crate) async fn subscribe_push_peer(pool: &PgPool, repo_id: Uuid, label: &str) -> Uuid {
    let peer_service =
        crate::services::peer_instance_service::PeerInstanceService::new(pool.clone());
    let peer = peer_service
        .register(
            crate::services::peer_instance_service::RegisterPeerInstanceRequest {
                name: format!("{label}-push-peer-{}", uuid::Uuid::new_v4()),
                endpoint_url: "https://push-peer.example.test".to_string(),
                region: None,
                cache_size_bytes: 1024 * 1024,
                sync_filter: None,
                api_key: "push-peer-key".to_string(),
            },
        )
        .await
        .expect("register push peer");
    peer_service
        .assign_repository(
            peer.id,
            repo_id,
            true,
            Some(crate::services::peer_instance_service::ReplicationMode::Push),
            None,
            None,
        )
        .await
        .expect("assign repo to push peer");
    peer.id
}

/// #4725: the artifact paths in `repo_id` that have a queued `push` sync task
/// for `peer_id`, in byte order of the path (#5011: not the database's
/// collation, under which `en_US.UTF-8` sorts `commits/...` before `_labels`).
/// A native-format hosted upload that forgot to queue replication yields an
/// empty vector.
pub(crate) async fn queued_push_paths(pool: &PgPool, peer_id: Uuid, repo_id: Uuid) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT a.path FROM sync_tasks st \
         JOIN artifacts a ON a.id = st.artifact_id \
         WHERE st.peer_instance_id = $1 AND st.task_type = 'push' \
           AND a.repository_id = $2 AND a.is_deleted = false \
         ORDER BY a.path COLLATE \"C\"",
    )
    .bind(peer_id)
    .bind(repo_id)
    .fetch_all(pool)
    .await
    .expect("list queued push sync tasks")
}

/// [`queued_push_paths`] for an upload that went through
/// `ArtifactService::finalize_upload`, which queues push sync tasks from a
/// spawned task, so the row can land after the HTTP response returns.
/// Polls (up to 5s) until `expected` is queued, then waits a short grace
/// period and reads again, so a task wrongly queued by a later upload in the
/// same test still shows up in the result.
pub(crate) async fn queued_push_paths_settled(
    pool: &PgPool,
    peer_id: Uuid,
    repo_id: Uuid,
    expected: &str,
) -> Vec<String> {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let queued = queued_push_paths(pool, peer_id, repo_id).await;
        if queued.iter().any(|p| p == expected) || tokio::time::Instant::now() >= deadline {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    queued_push_paths(pool, peer_id, repo_id).await
}

/// #4725: delete the peer registered by [`subscribe_push_peer`] (and with it
/// its subscriptions and queued tasks). No-op when the peer is already gone.
pub(crate) async fn delete_push_peer(pool: &PgPool, peer_id: Uuid) {
    let _ = sqlx::query("DELETE FROM peer_instances WHERE id = $1")
        .bind(peer_id)
        .execute(pool)
        .await;
}

/// Assert that the native publish just driven fired exactly ONE
/// `artifact.uploaded` (#3411, #3939), scoped to `repo_id` and identifying the
/// `artifacts` row it wrote for `(name, version)`.
///
/// Subscribe with `fx.state.event_bus.subscribe()` BEFORE sending the publish,
/// and call this before tearing the fixture down (it reads the row). Shared by
/// the per-format publish tests so a format that stops emitting, or starts
/// emitting twice (a second producer on the same path), fails the same way.
pub(crate) async fn assert_one_artifact_uploaded(
    events: &mut tokio::sync::broadcast::Receiver<crate::services::event_bus::DomainEvent>,
    pool: &PgPool,
    repo_id: Uuid,
    name: &str,
    version: &str,
) {
    let artifact_id: Uuid = sqlx::query_scalar(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND name = $2 AND version = $3 \
         AND is_deleted = false",
    )
    .bind(repo_id)
    .bind(name)
    .bind(version)
    .fetch_one(pool)
    .await
    .expect("the publish must have written an artifacts row");

    assert_one_artifact_uploaded_event(events, repo_id, artifact_id);
}

/// [`assert_one_artifact_uploaded`] for a write path whose artifact id the test
/// already holds (a promotion copy, a Git LFS object, a chunked upload).
pub fn assert_one_artifact_uploaded_event(
    events: &mut tokio::sync::broadcast::Receiver<crate::services::event_bus::DomainEvent>,
    repo_id: Uuid,
    artifact_id: Uuid,
) {
    let uploaded: Vec<_> = std::iter::from_fn(|| events.try_recv().ok())
        .filter(|e| e.event_type == "artifact.uploaded")
        .collect();
    assert_eq!(
        uploaded.len(),
        1,
        "the write of artifact {artifact_id} must emit exactly one artifact.uploaded, got {uploaded:?}"
    );
    assert_eq!(uploaded[0].repository_id, Some(repo_id));
    assert_eq!(
        uploaded[0].entity_id,
        artifact_id.to_string(),
        "the event must identify the artifacts row that was written"
    );
}

/// Id of the live `artifacts` row at `(repository, path)`.
pub(crate) async fn artifact_id_at(pool: &PgPool, repo_id: Uuid, path: &str) -> Uuid {
    sqlx::query_scalar(
        "SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
    )
    .bind(repo_id)
    .bind(path)
    .fetch_one(pool)
    .await
    .expect("read artifact id at path")
}

/// #5244: give `artifact_id` one completed scan with a high finding and score
/// `repository_id`, so a test can watch a delete take the finding out
pub(crate) async fn score_one_high_finding(pool: &PgPool, repository_id: Uuid, artifact_id: Uuid) {
    let scan_id: Uuid = sqlx::query_scalar(
        "INSERT INTO scan_results (artifact_id, repository_id, scan_type, status, completed_at) \
         VALUES ($1, $2, 'dependency', 'completed', NOW()) RETURNING id",
    )
    .bind(artifact_id)
    .bind(repository_id)
    .fetch_one(pool)
    .await
    .expect("insert scan");
    sqlx::query(
        "INSERT INTO scan_findings (scan_result_id, artifact_id, severity, title, cve_id, \
                                    affected_component, affected_version) \
         VALUES ($1, $2, 'high', 't', 'CVE-2031-5244', 'lib', '1')",
    )
    .bind(scan_id)
    .bind(artifact_id)
    .execute(pool)
    .await
    .expect("insert finding");
    crate::services::scan_result_service::ScanResultService::new(pool.clone())
        .recalculate_score(repository_id)
        .await
        .expect("recalculate_score");
    assert_eq!(score_findings(pool, repository_id).await, (1, 1));
}

/// `(total_findings, high_count)` of `repository_id`'s security score row
pub(crate) async fn score_findings(pool: &PgPool, repository_id: Uuid) -> (i32, i32) {
    sqlx::query_as(
        "SELECT total_findings, high_count FROM repo_security_scores WHERE repository_id = $1",
    )
    .bind(repository_id)
    .fetch_one(pool)
    .await
    .expect("score row")
}

/// [`score_findings`] once it reaches `want`, or after 5 s, for a refresh a
/// handler spawned off the request path
pub(crate) async fn score_findings_settled(
    pool: &PgPool,
    repository_id: Uuid,
    want: (i32, i32),
) -> (i32, i32) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let got = score_findings(pool, repository_id).await;
        if got == want || tokio::time::Instant::now() >= deadline {
            return got;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

/// Bundles all the per-test scaffolding so each handler test body is a
/// single helper call followed by assertions. Returned `None` indicates
/// the test should skip (no `DATABASE_URL`).
pub struct Fixture {
    pub pool: PgPool,
    pub user_id: Uuid,
    pub username: String,
    pub repo_id: Uuid,
    pub repo_key: String,
    pub storage_dir: PathBuf,
    pub state: SharedState,
}

impl Fixture {
    /// Spin up a pool, user, repository, and SharedState. Returns `None`
    /// when no `DATABASE_URL` is available so the test no-ops gracefully.
    /// `repo_type` is "local" / "remote" / "virtual"; `format` matches a
    /// `repository_format` enum value (e.g. "ansible", "cran").
    pub(crate) async fn setup(repo_type: &str, format: &str) -> Option<Self> {
        let pool = try_pool().await?;
        let (user_id, username) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_repo(&pool, repo_type, format).await;
        // Make the fixture user an ordinary repository member. This keeps the
        // authenticated-router smoke tests valid under per-repo authorization
        // without silently giving every fixture durable owner capability.
        grant_repo_access(&pool, repo_id, user_id).await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        Some(Self {
            pool,
            user_id,
            username,
            repo_id,
            repo_key,
            storage_dir,
            state,
        })
    }

    /// Flag the fixture repository as `promotion_only` (or clear the flag).
    /// Used by the format-native publish-gate tests to assert that a direct
    /// upload to a promotion_only repository is rejected.
    pub(crate) async fn set_promotion_only(&self, value: bool) {
        sqlx::query("UPDATE repositories SET promotion_only = $1 WHERE id = $2")
            .bind(value)
            .bind(self.repo_id)
            .execute(&self.pool)
            .await
            .expect("set promotion_only");
    }

    /// Switch curation on for the fixture repository, serving by default, and
    /// add one rule to it. A lower `priority` is evaluated first.
    pub(crate) async fn add_curation_rule(
        &self,
        package: &str,
        constraint: &str,
        action: &str,
        priority: i32,
    ) {
        sqlx::query(
            "UPDATE repositories SET curation_enabled = true, \
             curation_default_action = 'allow' WHERE id = $1",
        )
        .bind(self.repo_id)
        .execute(&self.pool)
        .await
        .expect("enable curation");
        sqlx::query(
            "INSERT INTO curation_rules (staging_repo_id, package_pattern, version_constraint, \
             architecture, action, priority, reason, created_by) \
             VALUES ($1, $2, $3, '*', $4, $5, 'version bound', $6)",
        )
        .bind(self.repo_id)
        .bind(package)
        .bind(constraint)
        .bind(action)
        .bind(priority)
        .bind(self.user_id)
        .execute(&self.pool)
        .await
        .expect("insert curation rule");
    }

    /// Remove the fixture repository's curation rules before its teardown.
    pub(crate) async fn drop_curation_rules(&self) {
        sqlx::query("DELETE FROM curation_rules WHERE staging_repo_id = $1")
            .bind(self.repo_id)
            .execute(&self.pool)
            .await
            .expect("delete curation rules");
    }

    /// Build a `RepoInfo` matching this fixture's repository. Mirrors the
    /// shape callers need for direct `proxy_helpers` invocations.
    pub fn repo_info(
        &self,
        repo_type: &str,
        upstream_url: Option<&str>,
    ) -> crate::api::handlers::proxy_helpers::RepoInfo {
        make_repo_info(
            self.repo_id,
            &self.repo_key,
            &self.storage_dir,
            repo_type,
            upstream_url,
        )
    }

    /// Build a router with no auth injected (handler will see `None`).
    pub fn router_anon(&self, router: Router<SharedState>) -> Router {
        router_anon(router, self.state.clone())
    }

    /// Build a router with auth injected for the fixture's user.
    pub fn router_with_auth(&self, router: Router<SharedState>) -> Router {
        let auth = make_auth(self.user_id, &self.username);
        router_with_auth(router, self.state.clone(), auth)
    }

    /// Drive the generic chunked upload flow (`/api/v1/uploads`: create a
    /// session, PATCH `payload` as its one chunk, complete it) for `path` in
    /// this fixture's repository, as the fixture user. `create_extra` fields
    /// are merged into the create body (e.g. replication metadata) and
    /// `replication` sets the replication header on create and complete.
    /// Returns the completion's status and body; panics if create or the
    /// chunk fails.
    pub(crate) async fn chunked_upload(
        &self,
        path: &str,
        payload: &[u8],
        create_extra: serde_json::Value,
        replication: bool,
    ) -> (StatusCode, Bytes) {
        let auth = make_auth(self.user_id, &self.username);
        self.chunked_upload_as(auth, path, payload, create_extra, replication)
            .await
    }

    /// [`Self::chunked_upload`] as `auth` (e.g. [`admin_auth`] for a trusted
    /// replication session).
    pub(crate) async fn chunked_upload_as(
        &self,
        auth: AuthExtension,
        path: &str,
        payload: &[u8],
        create_extra: serde_json::Value,
        replication: bool,
    ) -> (StatusCode, Bytes) {
        use sha2::{Digest, Sha256};
        assert!(
            !payload.is_empty(),
            "chunked_upload needs a non-empty payload (one Content-Range chunk)"
        );
        let app = || {
            crate::api::handlers::upload::router()
                .with_state(self.state.clone())
                .layer(Extension::<AuthExtension>(auth.clone()))
        };
        let mark = |mut req: Request<Body>| {
            if replication {
                req.headers_mut().insert(
                    "x-artifact-keeper-replication",
                    axum::http::HeaderValue::from_static("true"),
                );
            }
            req
        };
        let mut create = serde_json::json!({
            "repository_key": self.repo_key,
            "artifact_path": path,
            "total_size": payload.len() as i64,
            "checksum_sha256": hex::encode(Sha256::digest(payload)),
            "chunk_size": 1024 * 1024_i64,
        });
        if let (Some(body), Some(extra)) = (create.as_object_mut(), create_extra.as_object()) {
            body.extend(extra.clone());
        }
        let create = post(
            "/".to_string(),
            "application/json",
            Bytes::from(serde_json::to_vec(&create).unwrap()),
        );
        let (status, resp) = send(app(), mark(create)).await;
        assert_eq!(
            status,
            StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&resp)
        );
        let session: serde_json::Value = serde_json::from_slice(&resp).unwrap();
        let session_id = session["session_id"]
            .as_str()
            .expect("session_id")
            .to_string();

        let chunk = Request::builder()
            .method("PATCH")
            .uri(format!("/{session_id}"))
            .header(
                "content-range",
                format!("bytes 0-{}/{}", payload.len() - 1, payload.len()),
            )
            .header("content-type", "application/octet-stream")
            .body(Body::from(payload.to_vec()))
            .unwrap();
        let (status, resp) = send(app(), chunk).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&resp));

        let complete = Request::builder()
            .method("PUT")
            .uri(format!("/{session_id}/complete"))
            .body(Body::empty())
            .unwrap();
        send(app(), mark(complete)).await
    }

    /// Drop all rows owned by this fixture and remove the storage dir.
    pub(crate) async fn teardown(&self) {
        cleanup(&self.pool, self.repo_id, self.user_id).await;
        let _ = std::fs::remove_dir_all(&self.storage_dir);
    }
}

/// GHSA-483p-hm66-v5qh, at the download route of one format: a `< release`
/// block rule refuses a pre-release of `release` and lets `release` itself
/// through, on a Remote and on a Virtual repository.
///
/// `uri` builds the download request for a repository key and a version. The
/// repositories have no upstream and no members, so a request curation lets
/// through ends in some other error than its 403.
pub(crate) async fn assert_block_rule_covers_prerelease(
    format: &str,
    router: fn() -> Router<SharedState>,
    package: &str,
    uri: fn(&str, &str) -> String,
    release: &str,
    prerelease: &str,
) {
    for repo_type in ["remote", "virtual"] {
        let Some(fx) = Fixture::setup(repo_type, format).await else {
            return;
        };
        fx.add_curation_rule(package, &format!("< {release}"), "block", 100)
            .await;

        let mut got = Vec::new();
        for version in [prerelease, release] {
            let (status, body) =
                send(fx.router_anon(router()), get(uri(&fx.repo_key, version))).await;
            let refused = status == StatusCode::FORBIDDEN
                && String::from_utf8_lossy(&body).contains("curation_blocked");
            got.push((version, refused, status));
        }
        fx.drop_curation_rules().await;
        fx.teardown().await;
        assert!(
            got[0].1 && !got[1].1 && got[1].2 != StatusCode::FORBIDDEN,
            "{format} {repo_type}: `< {release}` must refuse only {prerelease}, \
             got (version, refused by curation, status) {got:?}"
        );
    }
}

/// Build a [`crate::services::proxy_service::ProxyService`] backed by a
/// filesystem cache at `storage_path`.
///
/// Pass a real `PgPool` from [`try_pool`] — `ProxyService::fetch_from_upstream`
/// calls `load_upstream_auth` which queries the database before every HTTP
/// request. A lazy/fake pool will cause that query to fail and the fetch to
/// return BAD_GATEWAY.
/// An in-memory `services::storage_service::StorageBackend` that advertises
/// presigned-redirect capability. Mirrors [`MemStorage`] (which implements the
/// *api-level* `crate::storage::StorageBackend`) but implements the FACADE
/// trait the proxy's redirect fast path actually calls
/// (`proxy.cache_storage_backend()` -> `supports_redirect()` /
/// `get_presigned_url()`). Used by the #3454 revert-proofs that must observe
/// WHICH cache key the proxy signs, so a hunk reverted to
/// `ProxyCacheScope::unscoped()` signs the wrong (unscoped) key and the test
/// fails.
#[derive(Default)]
pub struct PresignMemBackend {
    pub objects: std::sync::Mutex<std::collections::HashMap<String, Bytes>>,
    /// Keys removed right after their first successful `get`, to model an
    /// entry evicted (by another replica, or a lifecycle rule) between two
    /// reads of the same request.
    pub evict_after_read: std::sync::Mutex<std::collections::HashSet<String>>,
    /// Successful `get`s per key, so a test can count the sidecar reads one
    /// request costs (#6361).
    pub reads: std::sync::Mutex<std::collections::HashMap<String, usize>>,
}

impl PresignMemBackend {
    /// Seed a fresh positive cache entry (body + `__cache_meta__.json` sidecar)
    /// at the given keys, so `ProxyService::is_cache_fresh` returns true,
    /// `ProxyService::fresh_cache_redirect` returns the recorded sidecar, and
    /// the redirect/epoch paths proceed to derive and act on the scoped key.
    pub fn seed_fresh_entry(&self, content_key: &str, metadata_key: &str) {
        let mut g = self.objects.lock().unwrap();
        g.insert(content_key.to_string(), Bytes::from_static(b"cached-body"));
        g.insert(metadata_key.to_string(), fresh_cache_sidecar_bytes());
    }

    /// How many times `key` was read successfully.
    pub fn read_count(&self, key: &str) -> usize {
        self.reads.lock().unwrap().get(key).copied().unwrap_or(0)
    }
}

#[async_trait::async_trait]
impl crate::services::storage_service::StorageBackend for PresignMemBackend {
    async fn put(&self, key: &str, content: Bytes) -> crate::error::Result<()> {
        self.objects
            .lock()
            .unwrap()
            .insert(key.to_string(), content);
        Ok(())
    }
    async fn get(&self, key: &str) -> crate::error::Result<Bytes> {
        let mut objects = self.objects.lock().unwrap();
        let found = objects
            .get(key)
            .cloned()
            .ok_or_else(|| crate::error::AppError::NotFound(key.to_string()))?;
        *self
            .reads
            .lock()
            .unwrap()
            .entry(key.to_string())
            .or_default() += 1;
        if self.evict_after_read.lock().unwrap().contains(key) {
            objects.remove(key);
        }
        Ok(found)
    }
    async fn exists(&self, key: &str) -> crate::error::Result<bool> {
        Ok(self.objects.lock().unwrap().contains_key(key))
    }
    async fn delete(&self, key: &str) -> crate::error::Result<()> {
        self.objects.lock().unwrap().remove(key);
        Ok(())
    }
    async fn list(&self, prefix: Option<&str>) -> crate::error::Result<Vec<String>> {
        let g = self.objects.lock().unwrap();
        Ok(match prefix {
            Some(p) => g.keys().filter(|k| k.starts_with(p)).cloned().collect(),
            None => g.keys().cloned().collect(),
        })
    }
    async fn copy(&self, src: &str, dst: &str) -> crate::error::Result<()> {
        let mut g = self.objects.lock().unwrap();
        if let Some(v) = g.get(src).cloned() {
            g.insert(dst.to_string(), v);
        }
        Ok(())
    }
    async fn size(&self, key: &str) -> crate::error::Result<u64> {
        Ok(self
            .objects
            .lock()
            .unwrap()
            .get(key)
            .map(|b| b.len() as u64)
            .unwrap_or(0))
    }
    fn supports_redirect(&self) -> bool {
        true
    }
    async fn get_presigned_url(
        &self,
        key: &str,
        expires_in: std::time::Duration,
    ) -> crate::error::Result<Option<crate::storage::PresignedUrl>> {
        // The signed URL carries the exact object key, so a test can read the
        // 302 Location and assert which scoped key was signed.
        Ok(Some(crate::storage::PresignedUrl {
            url: format!(
                "https://signed.example.com/{key}?X-Amz-Algorithm=AWS4-HMAC-SHA256\
                 &X-Amz-Expires={}&X-Amz-Signature=deadbeef",
                expires_in.as_secs()
            ),
            expires_in,
            source: crate::storage::PresignedUrlSource::S3,
        }))
    }
}

/// A fresh, non-expired positive proxy-cache sidecar (no pinned `storage_etag`,
/// so `is_cache_fresh` and `fresh_cache_redirect` fall back to an
/// existence check of the body key).
pub fn fresh_cache_sidecar_bytes() -> Bytes {
    let meta = crate::services::proxy_service::CacheMetadata {
        cached_at: chrono::Utc::now(),
        upstream_etag: None,
        storage_etag: None,
        last_modified: None,
        negative_cached_until: None,
        quarantine_until: None,
        expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
        content_type: Some("application/octet-stream".to_string()),
        content_encoding: None,
        upstream_commit_sha: None,
        size_bytes: 11,
        checksum_sha256: String::new(),
    };
    Bytes::from(serde_json::to_vec(&meta).expect("serialize fresh sidecar"))
}

/// How the sidecar of a proxy-cache row seeded by [`CacheRowRig::row`] reads
/// (#6433).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CacheRowSidecar {
    /// Fresh, outside any hold, recording the row's size.
    Fresh,
    /// Fresh, inside its Package Age Policy hold.
    Held,
    /// Expired.
    Stale,
    /// No sidecar at all.
    Missing,
    /// Fresh, but recording another size: the entry was refilled.
    OtherSize,
    /// Fresh, and refilled with other bytes of the same size: the body and
    /// the sidecar agree, the row still records the earlier digest.
    OtherBytes,
    /// Fresh and agreeing with the row, but the stored body is another one of
    /// the same size.
    ChangedBody,
}

/// A Remote whose proxy cache is a presign-capable in-memory backend, holding
/// `artifacts` rows keyed on its cache entries the way releases before 1.2.0
/// recorded a cached file (#6433).
pub(crate) struct CacheRowRig {
    pub(crate) fx: Fixture,
    pub(crate) state: SharedState,
    pub(crate) backend: Arc<PresignMemBackend>,
    pub(crate) repo: crate::api::handlers::proxy_helpers::RepoInfo,
}

impl CacheRowRig {
    pub(crate) async fn setup(format: &str) -> Option<Self> {
        let fx = Fixture::setup("remote", format).await?;
        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let repo = fx.repo_info("remote", Some("http://127.0.0.1:1"));
        let (proxy, backend) = build_scoped_presign_proxy(
            fx.pool.clone(),
            crate::services::proxy_cache_scope::ProxyCacheScope::unscoped(),
        );
        let state = build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        Some(Self {
            fx,
            state,
            backend,
            repo,
        })
    }

    /// Seed `artifact_path` as a proxy-cache row of the Remote: its body in
    /// the cache and the repository's storage, its sidecar per `sidecar`, and
    /// the row (`name`, `version`) keyed on the entry. Returns the stored body.
    pub(crate) async fn row(
        &self,
        artifact_path: &str,
        name: &str,
        version: &str,
        sidecar: CacheRowSidecar,
    ) -> Bytes {
        let stored = Bytes::from(format!("cached-row-{}", Uuid::new_v4()));
        let recorded = match sidecar {
            CacheRowSidecar::OtherBytes | CacheRowSidecar::ChangedBody => {
                Bytes::from(format!("cached-row-{}", Uuid::new_v4()))
            }
            _ => stored.clone(),
        };
        self.row_with(artifact_path, name, version, sidecar, &recorded, &stored)
            .await;
        stored
    }

    /// [`Self::row`] with the body given: the row records the digest of
    /// `recorded`, and `stored` is what the cache and the storage hold. The
    /// sidecar describes `stored`, except for
    /// [`CacheRowSidecar::ChangedBody`], where it describes `recorded`.
    pub(crate) async fn row_with(
        &self,
        artifact_path: &str,
        name: &str,
        version: &str,
        sidecar: CacheRowSidecar,
        recorded: &Bytes,
        stored: &Bytes,
    ) {
        use sha2::Digest as _;
        let sha256 = |bytes: &Bytes| hex::encode(sha2::Sha256::digest(bytes));
        let prefix = format!("proxy-cache/{}/{artifact_path}", self.fx.repo_key);
        let storage_key = format!("{prefix}/__content__");
        let described = if sidecar == CacheRowSidecar::ChangedBody {
            recorded
        } else {
            stored
        };
        let now = chrono::Utc::now();
        let hour = chrono::Duration::hours(1);
        let meta = crate::services::proxy_service::CacheMetadata {
            cached_at: now,
            upstream_etag: None,
            storage_etag: None,
            last_modified: None,
            negative_cached_until: None,
            quarantine_until: (sidecar == CacheRowSidecar::Held).then(|| now + hour),
            expires_at: if sidecar == CacheRowSidecar::Stale {
                now - hour
            } else {
                now + hour
            },
            content_type: Some("application/octet-stream".to_string()),
            content_encoding: None,
            upstream_commit_sha: None,
            size_bytes: described.len() as i64 + i64::from(sidecar == CacheRowSidecar::OtherSize),
            checksum_sha256: sha256(described),
        };
        {
            let mut objects = self.backend.objects.lock().unwrap();
            objects.insert(storage_key.clone(), stored.clone());
            if sidecar != CacheRowSidecar::Missing {
                objects.insert(
                    format!("{prefix}/__cache_meta__.json"),
                    Bytes::from(serde_json::to_vec(&meta).expect("serialize sidecar")),
                );
            }
        }
        seed_artifact_with_checksum(
            &self.state,
            &self.fx.pool,
            &self.repo,
            &storage_key,
            artifact_path,
            name,
            version,
            "application/octet-stream",
            stored.clone(),
            self.fx.user_id,
            &sha256(recorded),
        )
        .await;
    }

    pub(crate) async fn teardown(self) {
        self.fx.teardown().await;
    }
}

/// A [`ProxyService`] whose proxy cache lives in a presign-capable in-memory
/// backend under an explicit `scope`. Returns the backend so a test can seed
/// scoped cache entries and read them back. The returned proxy shares the
/// backend `Arc`, so seeds are visible through `proxy.cache_storage_backend()`.
pub fn build_scoped_presign_proxy(
    pool: PgPool,
    scope: crate::services::proxy_cache_scope::ProxyCacheScope,
) -> (
    Arc<crate::services::proxy_service::ProxyService>,
    Arc<PresignMemBackend>,
) {
    use crate::services::storage_service::StorageService;
    let backend = Arc::new(PresignMemBackend::default());
    let proxy = Arc::new(crate::services::proxy_service::ProxyService::new(
        pool,
        Arc::new(StorageService::new(backend.clone())),
        scope,
    ));
    (proxy, backend)
}

pub fn build_proxy_service_with_fs(
    pool: PgPool,
    storage_path: &str,
) -> Arc<crate::services::proxy_service::ProxyService> {
    use crate::services::storage_service::{FilesystemBackend, StorageService};
    let backend = Arc::new(FilesystemBackend::new(std::path::PathBuf::from(
        storage_path,
    )));
    Arc::new(crate::services::proxy_service::ProxyService::new(
        pool,
        Arc::new(StorageService::new(backend)),
        crate::services::proxy_cache_scope::ProxyCacheScope::unscoped(),
    ))
}

/// Build a [`SharedState`] that includes `proxy` as the proxy service.
/// Accepts any `PgPool` so callers can supply a lazy/fake pool for tests
/// that do not need a real database.
/// Construct an [`AppState`] from `config` plus a fresh filesystem storage
/// backend + empty registry rooted at `storage_path`. Shared spine of the
/// `build_state*` constructors.
fn app_state_with(config: Config, pool: PgPool, storage_path: &str) -> crate::api::AppState {
    let storage: Arc<dyn crate::storage::StorageBackend> = Arc::new(
        crate::storage::filesystem::FilesystemStorage::new(storage_path),
    );
    // Production parity (#3368): the registry knows the global storage root,
    // so reserved bucket-root namespaces resolve there rather than under a
    // per-repository directory.
    let registry = Arc::new(
        crate::storage::StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        )
        .with_filesystem_bucket_root(storage_path),
    );
    crate::api::AppState::new(config, pool, storage, registry)
}

pub fn build_state_with_proxy(
    pool: PgPool,
    storage_path: &str,
    proxy: Arc<crate::services::proxy_service::ProxyService>,
) -> crate::api::SharedState {
    let mut state = app_state_with(cfg(storage_path), pool, storage_path);
    state.set_proxy_service(proxy);
    Arc::new(state)
}

/// Like [`build_state_with_proxy`], but lets the caller adjust the test
/// [`Config`] before the state is built (e.g. disabling the npm
/// computed-packument cache so a test exercises the per-request merge).
pub fn build_state_with_proxy_with(
    pool: PgPool,
    storage_path: &str,
    proxy: Arc<crate::services::proxy_service::ProxyService>,
    mutate: impl FnOnce(&mut Config),
) -> crate::api::SharedState {
    let mut config = cfg(storage_path);
    mutate(&mut config);
    let mut state = app_state_with(config, pool, storage_path);
    state.set_proxy_service(proxy);
    Arc::new(state)
}

/// Like [`build_state_with_proxy`] but also wires a
/// [`crate::services::scanner_service::ScannerService`] onto the state, so
/// handler tests can exercise the inline proxy scan + verdict-freshness wiring
/// end-to-end (#2954/#2976): the serve path only re-scans (and only consults
/// the live CVE-scanner version) when a scanner service is present.
pub fn build_state_with_proxy_and_scanner(
    pool: PgPool,
    storage_path: &str,
    proxy: Arc<crate::services::proxy_service::ProxyService>,
    scanner: Arc<crate::services::scanner_service::ScannerService>,
) -> crate::api::SharedState {
    let mut state = app_state_with(cfg(storage_path), pool, storage_path);
    state.set_proxy_service(proxy);
    state.set_scanner_service(scanner);
    Arc::new(state)
}

/// Enable scan-on-proxy for a repository with the given
/// `proxy_scan_action` (`"fail_open"` / `"fail_closed"`). Shared by the
/// inline scan-and-block handler tests (#2954 PyPI, #3003 npm).
/// A pool on which the `scan_configs` table cannot be read (#4365 item 5):
/// every session's `search_path` puts a private schema first, holding a
/// `scan_configs` view that raises `division_by_zero` on any row it reads.
/// Every other table resolves to the real one, so a handler gets as far as
/// its scan-policy read and fails there, exactly as on a database fault.
/// Only rows that exist fault, so the repository under test needs a
/// `scan_configs` row ([`enable_proxy_scan`]). Returns the pool and the
/// schema to pass to [`drop_unreadable_scan_configs`]. `None` without a DB.
pub(crate) async fn pool_with_unreadable_scan_configs() -> Option<(PgPool, String)> {
    let base = try_pool().await?;
    let url = crate::testing::require_db_url()?;
    let schema = format!("ak_fault_{}", Uuid::new_v4().simple());
    for sql in [
        format!("CREATE SCHEMA {schema}"),
        format!(
            "CREATE VIEW {schema}.scan_configs AS \
             SELECT s.* FROM public.scan_configs s \
             WHERE 1 / (s.block_on_policy_violation::int * 0) = 1"
        ),
    ] {
        // The schema name is generated here (a UUID), never caller input.
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .execute(&base)
            .await
            .expect("create the unreadable scan_configs view");
    }
    let search_path = format!("SET search_path TO {schema}, public");
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .after_connect(move |conn, _| {
            let search_path = search_path.clone();
            Box::pin(async move {
                sqlx::query(sqlx::AssertSqlSafe(search_path))
                    .execute(conn)
                    .await?;
                Ok(())
            })
        })
        .connect(&url)
        .await
        .expect("connect the unreadable-config pool");
    Some((pool, schema))
}

/// Drop the schema [`pool_with_unreadable_scan_configs`] created.
pub(crate) async fn drop_unreadable_scan_configs(pool: &PgPool, schema: &str) {
    let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
        "DROP SCHEMA IF EXISTS {schema} CASCADE"
    )))
    .execute(pool)
    .await;
}

pub(crate) async fn enable_proxy_scan(pool: &PgPool, repo_id: Uuid, action: &str) {
    sqlx::query(
        "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, \
             scan_on_proxy, block_on_policy_violation, severity_threshold, \
             proxy_scan_action) \
         VALUES ($1, true, false, true, false, 'high', $2)",
    )
    .bind(repo_id)
    .bind(action)
    .execute(pool)
    .await
    .expect("enable scan-on-proxy");
}

/// A Maven-built jar declaring `<group>:<artifact>:<version>` in its own
/// `META-INF/maven/<group>/<artifact>/pom.properties` (#4100 scan-on-proxy
/// tests). A per-call nonce entry keeps every fixture's digest unique, since
/// proxy scan verdicts are global and keyed on the content digest.
pub fn maven_jar_fixture(group: &str, artifact: &str, version: &str) -> Vec<u8> {
    use std::io::Write;
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    zip.start_file(
        format!("META-INF/maven/{group}/{artifact}/pom.properties"),
        opts,
    )
    .expect("pom.properties entry");
    write!(
        zip,
        "groupId={group}\nartifactId={artifact}\nversion={version}\n"
    )
    .expect("pom.properties body");
    zip.start_file("nonce.txt", opts).expect("nonce entry");
    zip.write_all(Uuid::new_v4().to_string().as_bytes())
        .expect("nonce body");
    zip.finish().expect("finish jar").into_inner()
}

/// Seed a `vulnerable` (one critical) or `clean` proxy scan verdict for
/// `bytes`, returning its digest for [`drop_proxy_verdicts`].
pub(crate) async fn seed_proxy_verdict(
    pool: &PgPool,
    bytes: &[u8],
    repo_id: Uuid,
    vulnerable: bool,
) -> String {
    let digest = crate::api::handlers::proxy_helpers::sha256_hex(&Bytes::copy_from_slice(bytes));
    let (verdict, n, severity) = if vulnerable {
        ("vulnerable", 1, Some("critical"))
    } else {
        ("clean", 0, None)
    };
    crate::services::proxy_scan_service::ProxyScanService::new(pool.clone())
        .record_verdict(
            &digest,
            "grype",
            verdict,
            n,
            n,
            0,
            0,
            0,
            severity,
            Some("grype-0.99.0-test"),
            Some(repo_id),
        )
        .await
        .expect("seed proxy scan verdict");
    digest
}

/// Record on the stored verdict for `digest` the pin `pin` it was graded as,
/// as the inline gate records it (#4952). A pinned pull reuses a `clean`
/// verdict only when it carries a pin (#3396), so a test that seeds one for a
/// pinned format and expects it reused records the pin with it.
pub(crate) async fn pin_proxy_verdict(
    pool: &PgPool,
    digest: &str,
    pin: &crate::services::scanner_service::ExpectedComponent,
) {
    sqlx::query("UPDATE proxy_scan_results SET pin_identity = $2 WHERE checksum_sha256 = $1")
        .bind(digest)
        .bind(pin.pin_identity())
        .execute(pool)
        .await
        .expect("record the verdict's pin");
}

/// Remove the verdicts [`seed_proxy_verdict`] wrote.
pub(crate) async fn drop_proxy_verdicts(pool: &PgPool, digests: &[String]) {
    sqlx::query("DELETE FROM proxy_scan_results WHERE checksum_sha256 = ANY($1)")
        .bind(digests)
        .execute(pool)
        .await
        .expect("cleanup proxy_scan_results");
}

/// Proxy downloads recorded for `path` on `repo_id` (#3446 / #4100
/// exactly-once assertions).
pub(crate) async fn proxy_downloads_recorded(pool: &PgPool, repo_id: Uuid, path: &str) -> i64 {
    crate::services::proxy_catalog::download_counts_by_paths(pool, repo_id, &[path.to_string()])
        .await
        .expect("download counts")
        .get(path)
        .copied()
        .unwrap_or(0)
}

/// Attach a new public Remote repository of `format`, proxying `upstream`, to
/// `virtual_id` at `priority`. Returns `(id, key, storage dir)`.
pub(crate) async fn attach_remote_member(
    pool: &PgPool,
    virtual_id: Uuid,
    format: &str,
    upstream: &str,
    priority: i32,
) -> (Uuid, String, PathBuf) {
    let (member_id, member_key, member_dir) = create_repo(pool, "remote", format).await;
    sqlx::query("UPDATE repositories SET upstream_url = $1, is_public = true WHERE id = $2")
        .bind(upstream)
        .bind(member_id)
        .execute(pool)
        .await
        .expect("configure remote member");
    link_virtual_member(pool, virtual_id, member_id, priority).await;
    (member_id, member_key, member_dir)
}

/// Turn on the Package Age Policy hold (#1770) for a Remote repository, so
/// every freshly proxied object is held (`409`) for `minutes`.
pub(crate) async fn enable_proxy_quarantine(pool: &PgPool, repo_id: Uuid, minutes: i64) {
    sqlx::query(
        "INSERT INTO repository_config (repository_id, key, value) \
         VALUES ($1, 'quarantine_enabled', 'true'), \
                ($1, 'quarantine_duration_minutes', $2)",
    )
    .bind(repo_id)
    .bind(minutes.to_string())
    .execute(pool)
    .await
    .expect("enable quarantine config");
    crate::services::quarantine_service::invalidate_config_cache(repo_id);
}

/// Make every upload-hold write on `repo_id`'s artifact rows fail, as a
/// database error would (GHSA-7jgx-44vm-93pr). A trigger scoped to the
/// repository, so tests running in parallel on other repositories are not
/// affected. Undo it with [`restore_upload_hold_writes`] before asserting.
pub(crate) async fn fail_upload_hold_writes(pool: &PgPool, repo_id: Uuid) {
    let tag = repo_id.simple();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE FUNCTION ak_test_fail_hold_{tag}() RETURNS trigger LANGUAGE plpgsql AS \
         $$ BEGIN RAISE EXCEPTION 'injected upload hold write failure'; END $$"
    )))
    .execute(pool)
    .await
    .expect("create the failing hold trigger function");
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "CREATE TRIGGER ak_test_fail_hold_{tag} BEFORE UPDATE ON artifacts FOR EACH ROW \
         WHEN (NEW.repository_id = '{repo_id}' AND NEW.quarantine_status = 'quarantined' \
               AND NEW.quarantine_source = 'upload') \
         EXECUTE FUNCTION ak_test_fail_hold_{tag}()"
    )))
    .execute(pool)
    .await
    .expect("create the failing hold trigger");
}

/// Undo [`fail_upload_hold_writes`].
pub(crate) async fn restore_upload_hold_writes(pool: &PgPool, repo_id: Uuid) {
    let name = format!("ak_test_fail_hold_{}", repo_id.simple());
    drop_test_trigger(pool, "artifacts", &name, &name).await;
}

/// The live `artifacts` row at `path` in `repo_id`: its id and hold columns.
pub(crate) async fn live_hold_at(
    pool: &PgPool,
    repo_id: Uuid,
    path: &str,
) -> Option<(Uuid, Option<String>, Option<chrono::DateTime<chrono::Utc>>)> {
    sqlx::query_as(
        "SELECT id, quarantine_status, quarantine_until FROM artifacts \
         WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
    )
    .bind(repo_id)
    .bind(path)
    .fetch_optional(pool)
    .await
    .expect("read the live row's hold")
}

/// Whether `until` is a fresh upload hold of about an hour (the tests'
/// `quarantine_duration_minutes = 60`), not an inherited, nearly spent one.
pub(crate) fn is_fresh_hour_hold(until: Option<chrono::DateTime<chrono::Utc>>) -> bool {
    until.is_some_and(|u| u > chrono::Utc::now() + chrono::Duration::minutes(55))
}

/// An upstream file for [`assert_age_policy_statuses`]: its path, body, and
/// whether upstream dates it now (`young`) or in 2015.
pub(crate) struct DatedFile {
    pub path: &'static str,
    pub body: Vec<u8>,
    pub young: bool,
}

/// #7237: GET each request path (relative to the repository) in order from a
/// public Remote of `format` under a one day Package Age Policy, proxying an
/// upstream that serves `files` with their dates, and assert its status.
pub(crate) async fn assert_age_policy_statuses(
    format: &str,
    router: fn() -> Router<SharedState>,
    files: Vec<DatedFile>,
    expected: &[(&str, StatusCode)],
) {
    use wiremock::matchers::{method, path};
    let Some(fx) = Fixture::setup("remote", format).await else {
        return;
    };
    publish_repo(&fx.pool, fx.repo_id).await;
    let upstream = wiremock::MockServer::start().await;
    let date = |young: bool| {
        let at = if young {
            chrono::Utc::now()
        } else {
            chrono::DateTime::from_timestamp(1_445_412_480, 0).expect("2015")
        };
        at.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
    };
    for file in files {
        wiremock::Mock::given(method("GET"))
            .and(path(format!("/{}", file.path)))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .insert_header("last-modified", date(file.young).as_str())
                    .set_body_bytes(file.body),
            )
            .mount(&upstream)
            .await;
    }
    let (state, _cache) = rewire_remote_proxy(&fx, &upstream.uri()).await;
    enable_proxy_quarantine(&fx.pool, fx.repo_id, 1440).await;
    let mut got = Vec::new();
    for (request, _) in expected {
        let app = router_anon(router(), state.clone());
        let (status, _) = send(app, get(format!("/{}/{request}", fx.repo_key))).await;
        got.push((*request, status));
    }
    crate::services::quarantine_service::invalidate_config_cache(fx.repo_id);
    fx.teardown().await;
    assert_eq!(
        got, expected,
        "{format} Remote under the Package Age Policy"
    );
}

/// Build a state whose scanner service holds exactly the given mock leaf
/// scanners, wired over the fixture's storage + a real proxy service. Shared
/// by the #2976 verdict-freshness handler tests across formats so each format
/// file does not re-assemble the ScannerService by hand.
pub fn build_scan_state_with_leaf_scanners(
    fx: &Fixture,
    storage_path: &str,
    scanners: Vec<Arc<dyn crate::services::scanner_service::Scanner>>,
) -> crate::api::SharedState {
    let proxy = build_proxy_service_with_fs(fx.pool.clone(), storage_path);
    let svc = crate::services::scanner_service::ScannerService::new_for_test_with_scanners(
        fx.pool.clone(),
        scanners,
        fx.state.storage.clone(),
        fx.state.storage_registry.clone(),
        storage_path.to_string(),
        fx.storage_dir
            .join("scan-workspace")
            .to_string_lossy()
            .into_owned(),
    );
    build_state_with_proxy_and_scanner(fx.pool.clone(), storage_path, proxy, Arc::new(svc))
}

/// Leaf scanner for the #4166 scan-on-upload handler tests: applies to
/// everything and completes clean. Its rows use scan_type `malware` -- allowed
/// by the `scan_results_scan_type_check` constraint and used by no real
/// scanner -- so the tests count only its rows.
struct UploadProbeScanner;

#[async_trait::async_trait]
impl crate::services::scanner_service::Scanner for UploadProbeScanner {
    fn name(&self) -> &str {
        "upload-probe"
    }

    fn scan_type(&self) -> &str {
        "malware"
    }

    async fn scan(
        &self,
        _artifact: &crate::models::artifact::Artifact,
        _metadata: Option<&crate::models::artifact::ArtifactMetadata>,
        _content: &Bytes,
    ) -> crate::error::Result<crate::services::scanner_service::ScanOutput> {
        Ok(crate::services::scanner_service::ScanOutput::default())
    }
}

/// #4166: send one native upload `req` through `router` for `fx`'s repository
/// with scanning enabled and `scan_on_upload = on_upload`, then return how many
/// probe (`malware`) scan rows the repository has once `budget` elapses or the
/// first row lands. Shared by the per-format scan-on-upload tests.
pub(crate) async fn native_upload_probe_scans(
    fx: &Fixture,
    router: Router<SharedState>,
    req: Request<Body>,
    on_upload: bool,
    budget: std::time::Duration,
) -> i64 {
    sqlx::query(
        "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, \
             scan_on_proxy, block_on_policy_violation, severity_threshold) \
         VALUES ($1, true, $2, false, false, 'high')",
    )
    .bind(fx.repo_id)
    .bind(on_upload)
    .execute(&fx.pool)
    .await
    .expect("seed scan_configs");

    let storage_path = fx.storage_dir.to_string_lossy().into_owned();
    let state =
        build_scan_state_with_leaf_scanners(fx, &storage_path, vec![Arc::new(UploadProbeScanner)]);
    let app = router_with_auth(router, state, make_auth(fx.user_id, &fx.username));
    let (status, body) = send(app, req).await;
    assert!(
        status.is_success(),
        "native upload failed: {status} {}",
        String::from_utf8_lossy(&body)
    );

    let deadline = std::time::Instant::now() + budget;
    loop {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM scan_results \
             WHERE repository_id = $1 AND scan_type = 'malware'",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("count scan_results");
        if n > 0 || std::time::Instant::now() >= deadline {
            return n;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// #5946: leaf scanner for the queued scan_on_upload tests. Like
/// [`UploadProbeScanner`] (scan_type `malware`, applies to everything) but it
/// reports one finding, so the queued and in-process paths are compared on
/// what they record rather than on a row count.
struct FindingProbeScanner;

/// The CVE [`FindingProbeScanner`] reports.
pub const PROBE_FINDING_CVE: &str = "CVE-2026-59460";

#[async_trait::async_trait]
impl crate::services::scanner_service::Scanner for FindingProbeScanner {
    fn name(&self) -> &str {
        "finding-probe"
    }

    fn scan_type(&self) -> &str {
        "malware"
    }

    async fn scan(
        &self,
        _artifact: &crate::models::artifact::Artifact,
        _metadata: Option<&crate::models::artifact::ArtifactMetadata>,
        _content: &Bytes,
    ) -> crate::error::Result<crate::services::scanner_service::ScanOutput> {
        Ok(crate::services::scanner_service::ScanOutput {
            findings: vec![crate::models::security::RawFinding {
                severity: crate::models::security::Severity::High,
                title: "probe finding".to_string(),
                description: None,
                cve_id: Some(PROBE_FINDING_CVE.to_string()),
                affected_component: Some("probe".to_string()),
                affected_version: Some("1.0".to_string()),
                fixed_version: None,
                source: Some("finding-probe".to_string()),
                source_url: None,
                finding_class: crate::models::security::FindingClass::Vulnerability,
            }],
            ..Default::default()
        })
    }
}

/// One probe scan row: artifact path, status, findings count, CVE ids.
pub type ProbeScanRow = (String, String, i32, Vec<String>);

/// What a [`scan_on_upload_probe`] run left behind.
#[derive(Debug)]
pub struct ScanOnUploadProbe {
    /// `(kind, state)` of the repository's queue jobs once the uploads
    /// returned, before any worker ran. Empty on the in-process path.
    pub jobs_before_worker: Vec<(String, String)>,
    /// Probe scan rows that existed before the worker started.
    pub scans_before_worker: usize,
    /// Probe scan rows once every scan finished, ordered.
    pub rows: Vec<ProbeScanRow>,
    /// Queue jobs left for the repository at the end.
    pub jobs_left: usize,
}

async fn probe_scan_rows(pool: &PgPool, repo_id: Uuid) -> Vec<ProbeScanRow> {
    sqlx::query_as(
        "SELECT a.path, sr.status, sr.findings_count, \
                COALESCE(array_agg(f.cve_id ORDER BY f.cve_id) \
                         FILTER (WHERE f.cve_id IS NOT NULL), '{}') \
         FROM scan_results sr \
         JOIN artifacts a ON a.id = sr.artifact_id \
         LEFT JOIN scan_findings f ON f.scan_result_id = sr.id \
         WHERE sr.repository_id = $1 AND sr.scan_type = 'malware' \
         GROUP BY sr.id, a.path, sr.status, sr.findings_count \
         ORDER BY a.path, sr.status",
    )
    .bind(repo_id)
    .fetch_all(pool)
    .await
    .expect("read probe scan rows")
}

async fn repository_scan_jobs(pool: &PgPool, repo_id: Uuid) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT q.kind, q.state FROM scan_queue q \
         LEFT JOIN artifacts a ON a.id = q.artifact_id \
         WHERE q.repository_id = $1 OR a.repository_id = $1 \
         ORDER BY q.kind, q.state",
    )
    .bind(repo_id)
    .fetch_all(pool)
    .await
    .expect("read scan_queue")
}

/// #5946: send `uploads` requests from `make_req` through `router` for `fx`'s
/// repository with `scan_enabled` + `scan_on_upload`, scanning with
/// [`FindingProbeScanner`]. With `queued` the durable queue is on and no
/// worker runs until every upload returned, so the queue rows can be read
/// first; then one starts. Waits up to `budget` for every probe scan row to
/// leave `running` and, when queued, for the repository's jobs to drain.
///
/// A `queued` caller belongs in nextest's `db-serial` group (name it
/// `*_queued`): the worker it starts claims every due job.
pub(crate) async fn scan_on_upload_probe(
    fx: &Fixture,
    router: Router<SharedState>,
    make_req: impl Fn() -> Request<Body>,
    uploads: usize,
    queued: bool,
    budget: std::time::Duration,
) -> ScanOnUploadProbe {
    sqlx::query(
        "INSERT INTO scan_configs (repository_id, scan_enabled, scan_on_upload, \
             scan_on_proxy, block_on_policy_violation, severity_threshold) \
         VALUES ($1, true, true, false, false, 'high')",
    )
    .bind(fx.repo_id)
    .execute(&fx.pool)
    .await
    .expect("seed scan_configs");

    let storage_path = fx.storage_dir.to_string_lossy().into_owned();
    let state =
        build_scan_state_with_leaf_scanners(fx, &storage_path, vec![Arc::new(FindingProbeScanner)]);
    let state = if queued {
        with_scan_queue(state)
    } else {
        state
    };
    for _ in 0..uploads {
        let app = router_with_auth(
            router.clone(),
            state.clone(),
            make_auth(fx.user_id, &fx.username),
        );
        let (status, body) = send(app, make_req()).await;
        assert!(
            status.is_success(),
            "upload failed: {status} {}",
            String::from_utf8_lossy(&body)
        );
    }

    let jobs_before_worker = repository_scan_jobs(&fx.pool, fx.repo_id).await;
    let scans_before_worker = if queued {
        probe_scan_rows(&fx.pool, fx.repo_id).await.len()
    } else {
        0
    };
    let _worker = queued.then(|| start_scan_worker(&state));

    let deadline = std::time::Instant::now() + budget;
    loop {
        let rows = probe_scan_rows(&fx.pool, fx.repo_id).await;
        let jobs_left = repository_scan_jobs(&fx.pool, fx.repo_id).await.len();
        let settled = !rows.is_empty()
            && rows.iter().all(|(_, status, _, _)| status != "running")
            && (!queued || jobs_left == 0);
        if settled || std::time::Instant::now() >= deadline {
            return ScanOnUploadProbe {
                jobs_before_worker,
                scans_before_worker,
                rows,
                jobs_left,
            };
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// Like [`build_state_with_proxy`] but also wires an [`AgeGateService`] onto the
/// state so handler tests can exercise the download age gate end-to-end
/// (`serve_file` / `serve_tarball` only enforce the gate when the service is
/// present; when it is `None` every check returns `Allow`).
pub fn build_state_with_proxy_and_age_gate(
    pool: PgPool,
    storage_path: &str,
    proxy: Arc<crate::services::proxy_service::ProxyService>,
) -> crate::api::SharedState {
    use crate::services::age_gate_service::AgeGateService;
    use crate::services::event_bus::EventBus;
    let mut state = app_state_with(cfg(storage_path), pool.clone(), storage_path);
    state.set_proxy_service(proxy);
    state.set_age_gate_service(Arc::new(AgeGateService::new(
        pool,
        Arc::new(EventBus::new(4)),
    )));
    Arc::new(state)
}

/// [`build_state_with_proxy_and_age_gate`] with `presigned_downloads_enabled =
/// true`, for the age gate's last-known-good redirect (#6418).
pub fn build_state_with_proxy_age_gate_presigned(
    pool: PgPool,
    storage_path: &str,
    proxy: Arc<crate::services::proxy_service::ProxyService>,
) -> crate::api::SharedState {
    use crate::services::age_gate_service::AgeGateService;
    use crate::services::event_bus::EventBus;
    let mut config = cfg(storage_path);
    config.presigned_downloads_enabled = true;
    let mut state = app_state_with(config, pool.clone(), storage_path);
    state.set_proxy_service(proxy);
    state.set_age_gate_service(Arc::new(AgeGateService::new(
        pool,
        Arc::new(EventBus::new(4)),
    )));
    Arc::new(state)
}

/// Like [`build_state_with_proxy`] but with `presigned_downloads_enabled = true`
/// so tests can drive the presigned-redirect gate (#1555). The filesystem
/// backend still reports `supports_redirect() == false`, so the redirect path
/// short-circuits to streaming — exactly the non-S3 fallback we want to cover.
pub fn build_state_with_proxy_presigned(
    pool: PgPool,
    storage_path: &str,
    proxy: Arc<crate::services::proxy_service::ProxyService>,
) -> crate::api::SharedState {
    let mut config = cfg(storage_path);
    config.presigned_downloads_enabled = true;
    let mut state = app_state_with(config, pool, storage_path);
    state.set_proxy_service(proxy);
    Arc::new(state)
}

/// Repoint a fixture's Remote repository at `upstream_url` and build a
/// [`SharedState`] wired with a real [`ProxyService`] whose proxy cache lives in
/// a fresh temp dir (returned so the caller keeps it alive for the request).
///
/// Shared by the format handlers' `remote download streams upstream blob`
/// regression tests (#1608 Phase 4): they mount a wiremock upstream, call this
/// to wire the proxy in, then drive the handler router end-to-end to exercise
/// the streaming pull-through branch (`proxy_fetch_streaming`).
pub(crate) async fn rewire_remote_proxy(
    fx: &Fixture,
    upstream_url: &str,
) -> (crate::api::SharedState, tempfile::TempDir) {
    sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
        .bind(upstream_url)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("update upstream_url");
    let dir = tempfile::tempdir().expect("tempdir");
    let proxy = build_proxy_service_with_fs(fx.pool.clone(), dir.path().to_str().unwrap());
    let state = build_state_with_proxy(fx.pool.clone(), dir.path().to_str().unwrap(), proxy);
    (state, dir)
}

// ---------------------------------------------------------------------------
// #3149 / #3184: Content-Encoding forwarding fixtures.
// ---------------------------------------------------------------------------

/// Build a body coded with `encoding`, returning `(plain, coded)`.
///
/// Shared across the npm / PyPI / OCI / generic-repository / cargo arms so the
/// suites do not each carry their own copy of the encoder block (the jscpd
/// duplication gate scores changed files). The payload is deliberately
/// repetitive so the coding actually shrinks it: the caller asserts
/// `coded != plain`, without which a "forwarding" test could pass while
/// proving nothing.
///
/// Exists because every #3149 fixture was gzip and every assertion was
/// `== Some("gzip")`, so replacing the forwarded value with a hardcoded
/// `"gzip"` literal left all fourteen tests green -- the builders were pinned
/// to "some coding is declared", not to "the UPSTREAM's coding is declared".
/// That is not academic: `http_client.rs` documents that S3 returns a stored
/// `Content-Encoding` regardless of the request, and S3 commonly stores `br`.
/// A brotli-stored wheel labelled `gzip` makes pip raise `DecodeError`
/// mid-stream, which is strictly worse than the bug being fixed.
///
/// Use a NON-gzip coding in at least one test per builder.
pub fn coded_fixture(encoding: &str, seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let plain = seed.repeat(64);
    let coded = code_bytes(encoding, &plain);
    assert_ne!(
        coded, plain,
        "fixture must actually be coded or the test proves nothing"
    );
    (plain, coded)
}

/// Apply `encoding` to arbitrary bytes.
///
/// [`coded_fixture`] builds its own repetitive plaintext, which is right when
/// the payload is opaque. Tests whose payload has to be a *specific* artifact —
/// a real wheel zip whose METADATA the server then extracts (#3193) — need to
/// code bytes they already have, so the encoder block lives here and both entry
/// points share it rather than each suite growing a copy (the jscpd duplication
/// gate scores changed files).
pub fn code_bytes(encoding: &str, plain: &[u8]) -> Vec<u8> {
    use flate2::write::{DeflateEncoder, GzEncoder};
    use flate2::Compression;
    use std::io::Write;

    match encoding {
        "gzip" => {
            let mut e = GzEncoder::new(Vec::new(), Compression::default());
            e.write_all(plain).expect("gzip encode");
            e.finish().expect("gzip finish")
        }
        "deflate" => {
            let mut e = DeflateEncoder::new(Vec::new(), Compression::default());
            e.write_all(plain).expect("deflate encode");
            e.finish().expect("deflate finish")
        }
        other => panic!("unsupported test coding {other}"),
    }
}

/// Send `uri` through `app`, require 200, and return `(body, headers)` for
/// the #3260 forwarding assertions ([`assert_coded_forward`] /
/// [`assert_plain_forward`]). Shared so the goproxy / rubygems / hex suites
/// do not each carry a probe wrapper (the jscpd duplication gate scores
/// changed files).
pub(crate) async fn probe_ok(app: Router, uri: String) -> (Bytes, axum::http::HeaderMap) {
    let (status, body, headers) = send_with_headers(app, get(uri)).await;
    assert_eq!(status, StatusCode::OK, "probe must proxy 200");
    (body, headers)
}

/// The pair of wiremock upstreams a #3260 verbatim-forward test drives,
/// together with the coding that was actually mounted on the coded one.
///
/// The coding lives ON the fixture — and every assertion reads it from here —
/// so an assertion cannot be satisfied by a handler that emits some *other*
/// coding. That is the whole point: the first cut of these helpers compared
/// the served header against the literal `"deflate"`, which made all three
/// suites pass with the production line rewritten to
/// `builder.header(CONTENT_ENCODING, "deflate")`. See [`coded_fixture`] for
/// why that failure mode (a `br` upstream mislabelled) is worse than the bug
/// #3260 fixed.
pub struct CodedUpstreams {
    /// The coding the coded upstream declares and its body is actually coded
    /// with. Every expectation below is derived from this field rather than
    /// from a literal, so the suites can vary it per format.
    pub encoding: String,
    /// The uncoded bytes: what `encoding` must decode the served body back to.
    pub plain: Vec<u8>,
    /// The coded bytes the coded upstream serves, byte for byte.
    pub coded: Vec<u8>,
    /// Upstream that declares `encoding` on every GET.
    pub coded_mock: wiremock::MockServer,
    /// Upstream that declares no coding on every GET (the positive control).
    pub plain_mock: wiremock::MockServer,
}

/// Mount a pair of wiremock upstreams for the #3260 verbatim-forward tests:
/// the first answers every GET with `coded` and `Content-Encoding: <encoding>`
/// declared, the second answers every GET with `plain` and no coding (the
/// positive control), both under `content_type`.
///
/// Shared across the goproxy / rubygems / hex arms so each suite does not
/// carry its own copy of the mock block (the jscpd duplication gate scores
/// changed files). Uses [`coded_fixture`], so callers should pass a NON-gzip
/// coding — see its doc for why a gzip fixture proves less — and the suites
/// should not all pass the SAME coding, or a hardcoded literal of that one
/// coding satisfies every assertion in the tree.
pub(crate) async fn coded_and_plain_upstreams(
    encoding: &str,
    content_type: &str,
    seed: &[u8],
) -> CodedUpstreams {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let (plain, coded) = coded_fixture(encoding, seed);
    let coded_mock = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", content_type)
                .insert_header("content-encoding", encoding)
                .set_body_bytes(coded.clone()),
        )
        .mount(&coded_mock)
        .await;
    let plain_mock = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", content_type)
                .set_body_bytes(plain.clone()),
        )
        .mount(&plain_mock)
        .await;
    CodedUpstreams {
        encoding: encoding.to_string(),
        plain,
        coded,
        coded_mock,
        plain_mock,
    }
}

impl CodedUpstreams {
    /// Assert a #3260 verbatim forward of the coded upstream's body: the
    /// coding THIS FIXTURE mounted is the one re-declared (RFC 9110 §8.4),
    /// `Content-Length` describes the coded bytes actually sent (§8.6), the
    /// bytes pass through unchanged, and the declared coding actually decodes
    /// the body back to `plain` — not merely "some header is present".
    pub fn assert_coded_forward(&self, headers: &axum::http::HeaderMap, body: &[u8], what: &str) {
        let served = headers
            .get(axum::http::header::CONTENT_ENCODING)
            .map(|v| v.to_str().unwrap());
        assert_eq!(
            served,
            Some(self.encoding.as_str()),
            "{what}: the UPSTREAM's Content-Encoding must be re-declared, not some \
             other coding (#3260)"
        );
        assert_eq!(
            headers
                .get(axum::http::header::CONTENT_LENGTH)
                .map(|v| v.to_str().unwrap().to_string()),
            Some(self.coded.len().to_string()),
            "{what}: Content-Length must describe the coded bytes actually sent"
        );
        assert_eq!(
            body, self.coded,
            "{what}: coded bytes must pass through verbatim"
        );
        // Decode with the coding the RESPONSE declared, not with the one the
        // fixture mounted: this is what the client does, so a mislabel that
        // slipped past the header assertion still fails here.
        assert_eq!(
            decode_coded(served.expect("checked above"), body),
            self.plain,
            "{what}: the client must be able to decode the body with the declared coding"
        );
    }

    /// Positive control for [`CodedUpstreams::assert_coded_forward`], same
    /// fixture: an UNCODED upstream body must be forwarded byte-identically
    /// and must NOT grow a spurious `Content-Encoding` header.
    pub fn assert_plain_forward(&self, headers: &axum::http::HeaderMap, body: &[u8], what: &str) {
        assert_eq!(
            headers.get(axum::http::header::CONTENT_ENCODING),
            None,
            "{what}: an uncoded upstream must not grow a Content-Encoding header"
        );
        assert_eq!(
            body, self.plain,
            "{what}: uncoded body must be forwarded byte-identically"
        );
    }

    /// How many GETs the CODED upstream has served for `path` so far.
    ///
    /// The barrier for the warm-cache (`resolve_virtual_metadata` Pass 1)
    /// probes: a second request whose count is unchanged was answered from
    /// the proxy cache, so the assertions that follow are about the cache-hit
    /// arm and not a second cold fan-out. Both the fixed and the broken shape
    /// of that arm reach this barrier, so it cannot mask a regression.
    pub(crate) async fn coded_hits(&self, path: &str) -> usize {
        self.coded_mock
            .received_requests()
            .await
            .expect("wiremock request recording is enabled")
            .iter()
            .filter(|r| r.url.path() == path)
            .count()
    }
}

/// Create a Remote repository of `format` pointed at `upstream_url`, plus a
/// Virtual repository of the same format whose sole member is that remote.
/// Returns `(remote_id, remote_key, virtual_id, virtual_key)`; the caller
/// cleans both up by deleting the repository rows (members cascade).
pub(crate) async fn create_remote_and_virtual(
    pool: &PgPool,
    format: &str,
    upstream_url: &str,
) -> (Uuid, String, Uuid, String) {
    let (remote_id, remote_key, _dir) = create_repo(pool, "remote", format).await;
    sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
        .bind(upstream_url)
        .bind(remote_id)
        .execute(pool)
        .await
        .expect("point remote upstream at mock");
    let (virtual_id, virtual_key, _vdir) = create_repo(pool, "virtual", format).await;
    sqlx::query(
        "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
         VALUES ($1, $2, 0)",
    )
    .bind(virtual_id)
    .bind(remote_id)
    .execute(pool)
    .await
    .expect("link remote as virtual member");
    // Every rig built on this pair probes ANONYMOUSLY, and since #3323 a
    // virtual repo resolves only the members the caller may read directly.
    // Publish the member so those fixtures keep testing what they are about —
    // verbatim Content-Type / Content-Encoding forwarding (#3281 / #3260) —
    // rather than the authorization filter.
    publish_repo(pool, remote_id).await;
    (remote_id, remote_key, virtual_id, virtual_key)
}

/// #5504 rig: a public Virtual of `format` over two public Remote members on
/// one mock server. The higher-priority member's upstream answers `404` for
/// everything (a genuine miss); the lower-priority one answers
/// `broken_status` for everything. Lets a test pin how a walk reads "member A
/// missed, member B failed" through the format's real router.
pub struct MissAndBrokenVirtual {
    pub virtual_key: String,
    pub repo_ids: Vec<Uuid>,
    /// Kept alive for the rig's lifetime; dropping it stops the upstream.
    pub upstream: wiremock::MockServer,
}

impl MissAndBrokenVirtual {
    pub(crate) async fn new(pool: &PgPool, format: &str, broken_status: u16) -> Self {
        use wiremock::matchers::path_regex;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        Mock::given(path_regex("^/miss/"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        Mock::given(path_regex("^/broken/"))
            .respond_with(ResponseTemplate::new(broken_status))
            .mount(&upstream)
            .await;
        let (virtual_id, virtual_key, _) = create_repo(pool, "virtual", format).await;
        publish_repo(pool, virtual_id).await;
        let mut repo_ids = vec![virtual_id];
        for (priority, prefix) in [(0, "miss"), (1, "broken")] {
            let (id, _, _) = create_repo(pool, "remote", format).await;
            sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
                .bind(format!("{}/{prefix}", upstream.uri()))
                .bind(id)
                .execute(pool)
                .await
                .expect("point remote upstream at mock");
            publish_repo(pool, id).await;
            link_virtual_member(pool, virtual_id, id, priority).await;
            repo_ids.push(id);
        }
        Self {
            virtual_key,
            repo_ids,
            upstream,
        }
    }

    pub(crate) async fn cleanup(self, pool: &PgPool) {
        for id in &self.repo_ids {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await;
        }
    }
}

/// Decode a body coded with `encoding` — the inverse of [`code_bytes`], so a
/// test can assert the client receives BYTES it can actually decode rather
/// than only that a header is present.
///
/// Takes the coding as a parameter (rather than hardcoding one decoder) so an
/// assertion can decode with the coding the RESPONSE declared. A decoder
/// pinned to a single coding cannot distinguish "forwarded the upstream's
/// coding" from "always emits that coding", which is exactly the hole the
/// #3260 suites shipped with.
pub fn decode_coded(encoding: &str, coded: &[u8]) -> Vec<u8> {
    use flate2::read::{DeflateDecoder, GzDecoder};
    use std::io::Read;

    let mut out = Vec::new();
    match encoding {
        "gzip" => GzDecoder::new(coded).read_to_end(&mut out),
        "deflate" => DeflateDecoder::new(coded).read_to_end(&mut out),
        other => panic!("unsupported test coding {other}"),
    }
    .expect("body must be decodable with the coding it declares");
    out
}

/// Decode a `deflate` body. Thin alias for [`decode_coded`] kept for the
/// #3149 / #3184 suites that only ever mount deflate.
pub fn inflate_deflate(coded: &[u8]) -> Vec<u8> {
    decode_coded("deflate", coded)
}

// ---------------------------------------------------------------------------
// #3281: Content-Type forwarding fixtures for Virtual verbatim metadata.
// ---------------------------------------------------------------------------

/// The distinctive `Content-Type` the [`Ct3281Rig`]'s typed upstream mounts.
/// Deliberately not any format's default literal, so an assertion against it
/// can only be satisfied by actually forwarding the MEMBER's type.
pub const CT_3281_TYPED: &str = "application/x-artifact-keeper-test-3281";

/// Mount an upstream that answers every GET with `body` and, when given,
/// declares `content_type`. Never declares a coding. `set_body_bytes` sets no
/// `Content-Type` of its own, so `None` yields a genuinely untyped response.
pub(crate) async fn upstream_with_optional_ct(
    content_type: Option<&str>,
    body: &[u8],
) -> wiremock::MockServer {
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let mut template = ResponseTemplate::new(200).set_body_bytes(body.to_vec());
    if let Some(ct) = content_type {
        template = template.insert_header("content-type", ct);
    }
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(template)
        .mount(&server)
        .await;
    server
}

/// Rig for the #3281 Virtual verbatim `Content-Type` probes, shared across
/// the goproxy / rubygems / hex suites (the jscpd duplication gate scores
/// changed files).
///
/// Holds two (Remote member + Virtual) pairs of one format: one whose member
/// upstream declares [`CT_3281_TYPED`] on every GET, one whose member
/// declares no `Content-Type` at all. A Virtual verbatim forward must serve
/// the member's type for the first and the caller's format default for the
/// second — the same contract the Remote arms already implement.
pub struct Ct3281Rig {
    pub state: crate::api::SharedState,
    /// Virtual repo whose member declares [`CT_3281_TYPED`].
    pub typed_virtual_key: String,
    /// Virtual repo whose member declares no `Content-Type`.
    pub untyped_virtual_key: String,
    repo_ids: Vec<Uuid>,
    _typed_mock: wiremock::MockServer,
    _untyped_mock: wiremock::MockServer,
    _cache_dir: tempfile::TempDir,
}

/// Build a [`Ct3281Rig`] for `format`, serving `body` from both member
/// upstreams. `fx` supplies only the DB + proxy-carrying state.
pub(crate) async fn setup_ct_3281_rig(fx: &Fixture, format: &str, body: &[u8]) -> Ct3281Rig {
    let typed_mock = upstream_with_optional_ct(Some(CT_3281_TYPED), body).await;
    let untyped_mock = upstream_with_optional_ct(None, body).await;
    let (state, cache_dir) = rewire_remote_proxy(fx, &typed_mock.uri()).await;
    let (typed_member_id, _tk, typed_virtual_id, typed_virtual_key) =
        create_remote_and_virtual(&fx.pool, format, &typed_mock.uri()).await;
    let (untyped_member_id, _uk, untyped_virtual_id, untyped_virtual_key) =
        create_remote_and_virtual(&fx.pool, format, &untyped_mock.uri()).await;
    Ct3281Rig {
        state,
        typed_virtual_key,
        untyped_virtual_key,
        repo_ids: vec![
            typed_virtual_id,
            typed_member_id,
            untyped_virtual_id,
            untyped_member_id,
        ],
        _typed_mock: typed_mock,
        _untyped_mock: untyped_mock,
        _cache_dir: cache_dir,
    }
}

impl Ct3281Rig {
    /// Probe `uri` (a 200-serving Virtual metadata endpoint) and assert the
    /// served `Content-Type`: the member's own [`CT_3281_TYPED`] through the
    /// typed pair, and `default_ct` (the caller's format literal) through the
    /// untyped pair. `uri_for` builds the URI from a virtual repo key.
    pub(crate) async fn assert_member_ct_forwarded(
        &self,
        router: Router<SharedState>,
        uri_for: impl Fn(&str) -> String,
        default_ct: &str,
        what: &str,
    ) {
        for (key, expected, case) in [
            (&self.typed_virtual_key, CT_3281_TYPED, "member-declared"),
            (&self.untyped_virtual_key, default_ct, "fallback-to-default"),
        ] {
            let app = router_anon(router.clone(), self.state.clone());
            let (_body, headers) = probe_ok(app, uri_for(key)).await;
            let served = headers
                .get(axum::http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok());
            assert_eq!(
                served,
                Some(expected),
                "{what} ({case}): a Virtual verbatim forward must serve the member \
                 upstream's Content-Type, falling back to the format default only \
                 when the member declares none (#3281)"
            );
        }
    }

    /// Delete the rig's repositories (members cascade out of the virtual
    /// membership table via FK).
    pub(crate) async fn cleanup(self, pool: &PgPool) {
        for id in &self.repo_ids {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(pool)
                .await;
        }
    }
}

/// Build a gzip-coded body, returning `(plain, coded)`.
///
/// Retained for the arms that assert GET/HEAD header parity, where the point
/// of the test is that two builders agree with each other rather than which
/// coding is in play. Prefer [`coded_fixture`] with a NON-gzip coding for
/// anything asserting that the UPSTREAM's coding is what gets forwarded: a
/// gzip fixture cannot tell that apart from a hardcoded `"gzip"`.
pub fn gzip_fixture(seed: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    let plain = seed.repeat(64);
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&plain).expect("gzip encode");
    let coded = encoder.finish().expect("gzip finish");
    assert_ne!(
        coded, plain,
        "fixture must actually be coded or the test proves nothing"
    );
    (plain, coded)
}

/// Read a header off a response as a `String`, or `None` when absent.
///
/// The #3149 tests assert both presence (proxied serve forwards the upstream
/// coding) and ABSENCE (an uncoded upstream must not have a coding
/// manufactured for it), so they need the negative case to be expressible.
pub fn header_str(
    headers: &axum::http::HeaderMap,
    name: axum::http::header::HeaderName,
) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// Collect a `Response` produced by calling a handler DIRECTLY (rather than
/// through a `Router`) into `(status, body, headers)`.
///
/// [`send_with_headers`] covers the router path; several #3149 arms are
/// reached by invoking the handler function with its extractors, which yields
/// a bare `Response`. Body buffering lives here because `.clippy.toml`
/// disallows `axum::body::to_bytes` at call sites under the #1608 streaming
/// invariant, and this module carries the documented exemption.
pub(crate) async fn collect_response(
    resp: axum::response::Response,
) -> (StatusCode, Bytes, axum::http::HeaderMap) {
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = to_bytes(resp.into_body(), 16 * 1024 * 1024)
        .await
        .expect("body");
    (status, body, headers)
}

/// An admin-shaped `Extension<Option<AuthExtension>>` payload for tests that
/// invoke a download handler (or `proxy_helpers` resolver) DIRECTLY rather than
/// through a router.
///
/// Since #3178 the virtual-repo byte resolvers filter members by caller, so a
/// direct call must supply one. A global admin reproduces the pre-#3178
/// unfiltered member set exactly, which keeps those tests measuring what they
/// were written to measure (resolution order, caching, telemetry) instead of
/// silently becoming authorization tests. Authorization itself is covered by
/// `repositories::virtual_member_authz_tests`.
///
/// No `users` row is required: `RepoVisibility::All` short-circuits before any
/// query.
pub fn admin_auth_ext() -> Option<AuthExtension> {
    Some(admin_auth(Uuid::new_v4(), "tdh-resolver-admin"))
}

/// Keeps a capturing subscriber installed as the thread default; see
/// [`set_capture_default`].
pub struct CaptureGuard {
    _default: tracing::subscriber::DefaultGuard,
    _second_dispatcher: tracing::Dispatch,
}

/// Install `subscriber` as this thread's default so that no other thread can
/// switch off the log lines it is there to see (#4803).
///
/// While only one dispatcher is registered, tracing-core computes a new
/// callsite's interest from the default of whichever thread reaches the
/// callsite first. A sibling test or a spawned worker with no subscriber then
/// caches "never" for that line, and the capture silently misses it. A second
/// live dispatcher makes every computation consult all live dispatchers, so
/// one is held for as long as the guard lives. The rebuild picks up callsites
/// whose registration was in flight while the dispatchers were being added.
///
/// Only events on this thread reach the subscriber, so run the code under test
/// on it (the default current-thread `#[tokio::test]` runtime does).
pub fn set_capture_default<S>(subscriber: S) -> CaptureGuard
where
    S: tracing::Subscriber + Send + Sync + 'static,
{
    let second_dispatcher = tracing::Dispatch::new(tracing_subscriber::registry());
    let default = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    CaptureGuard {
        _default: default,
        _second_dispatcher: second_dispatcher,
    }
}

/// Collects `tracing` output emitted on this thread while the guard returned
/// by [`LogCapture::install`] lives; read it back with [`LogCapture::text`].
///
/// A test asserting that a line is ABSENT must also assert that a control line
/// from the same capture is PRESENT. Without one, a capture that saw nothing
/// at all passes the assertion.
#[derive(Clone, Default)]
pub struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

impl LogCapture {
    /// Install a thread-default subscriber at `level` writing into this
    /// capture; logs are captured until the returned guard drops.
    pub fn install(&self, level: tracing::Level) -> CaptureGuard {
        set_capture_default(
            tracing_subscriber::fmt()
                .with_writer(self.clone())
                .with_max_level(level)
                .with_ansi(false)
                .finish(),
        )
    }

    /// Everything captured so far, lossily decoded.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for LogCapture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl tracing_subscriber::fmt::MakeWriter<'_> for LogCapture {
    type Writer = LogCapture;

    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}

#[test]
fn log_capture_sees_a_line_another_thread_reached_first_4803() {
    fn line_under_test() {
        tracing::debug!("4803 line under test");
    }
    let capture = LogCapture::default();
    let _guard = capture.install(tracing::Level::DEBUG);
    // A thread with no subscriber registers the callsite first, as a sibling
    // test or a spawned worker does.
    std::thread::spawn(line_under_test)
        .join()
        .expect("sibling thread");
    line_under_test();
    assert!(
        capture.text().contains("4803 line under test"),
        "a thread with no subscriber must not switch the line off: {:?}",
        capture.text()
    );
}

/// A transient failure of the virtual-member AUTHORIZATION query alone, for
/// the #4308 regressions: the member fetch (`virtual_repo_members` +
/// `repositories`) still succeeds, but the grant predicate an authenticated
/// non-admin caller's visibility filter evaluates (`role_assignments`) cannot
/// be read.
///
/// Holds an `ACCESS EXCLUSIVE` lock on `role_assignments` from its own
/// connection, and returns a separate small pool whose sessions run with a
/// short `lock_timeout`, so a query through that pool that touches the table
/// fails with a database error (the same `AppError::Database` shape as a pool
/// timeout) instead of waiting. Other tests touching the table only wait for
/// the guard to drop. Returns `None` without a database.
pub struct AuthzQueryOutage {
    pub pool: PgPool,
    lock: Option<sqlx::Transaction<'static, sqlx::Postgres>>,
}

impl AuthzQueryOutage {
    pub(crate) async fn start(lock_pool: &PgPool) -> Option<Self> {
        use std::str::FromStr;
        let url = crate::testing::require_db_url()?;
        let opts = sqlx::postgres::PgConnectOptions::from_str(&url)
            .expect("parse DATABASE_URL")
            .options([("lock_timeout", "300")]);
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(3)
            .acquire_timeout(std::time::Duration::from_secs(30))
            .connect_with(opts)
            .await
            .expect("connect lock-timeout pool");
        let mut tx = lock_pool.begin().await.expect("begin lock transaction");
        sqlx::query("LOCK TABLE role_assignments IN ACCESS EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await
            .expect("lock role_assignments");
        Some(Self {
            pool,
            lock: Some(tx),
        })
    }

    /// Release the lock (rolls the holding transaction back).
    pub(crate) async fn end(mut self) {
        if let Some(tx) = self.lock.take() {
            let _ = tx.rollback().await;
        }
        self.pool.close().await;
    }
}

/// A database that cannot answer queries on some tables, for the #5894
/// regressions: every query through [`Self::pool`] that reads one of
/// `tables` is cancelled by `statement_timeout` (`canceling statement due to
/// statement timeout`, the classification a 503 is answered for), while
/// every other query through it runs normally.
///
/// Each table is shadowed, in a schema of its own that only this pool puts
/// first on its `search_path`, by a view over a function that sleeps before
/// returning the real rows, so the stall happens even for a lookup that
/// matches nothing. Other tests and other pools never see the schema, so
/// unlike a table lock nothing else waits. Returns `None` without a database.
pub struct TableQueryOutage {
    pub pool: PgPool,
    admin: PgPool,
    schema: String,
}

impl TableQueryOutage {
    pub(crate) async fn start(admin: &PgPool, tables: &[&str]) -> Option<Self> {
        Self::start_with(admin, tables, true).await
    }

    /// The write-only variant (#5901): reads of `tables` through
    /// [`Self::pool`] answer the real rows at once, while every `INSERT`,
    /// `UPDATE` or `DELETE` on them fails (`cannot insert into view`: the
    /// shadow is a view with `OFFSET`, which PostgreSQL never updates through).
    /// That reaches a write that follows a read of the same table.
    pub(crate) async fn start_read_only(admin: &PgPool, tables: &[&str]) -> Option<Self> {
        Self::start_with(admin, tables, false).await
    }

    async fn start_with(admin: &PgPool, tables: &[&str], stall_reads: bool) -> Option<Self> {
        use std::str::FromStr;
        let url = crate::testing::require_db_url()?;
        let schema = format!("ak_outage_{}", Uuid::new_v4().simple());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE SCHEMA {schema}")))
            .execute(admin)
            .await
            .expect("create outage schema");
        for table in tables {
            if !stall_reads {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "CREATE VIEW {schema}.{table} AS SELECT * FROM public.{table} OFFSET 0"
                )))
                .execute(admin)
                .await
                .expect("create read-only view");
                continue;
            }
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE FUNCTION {schema}.stall_{table}() RETURNS SETOF public.{table} \
                 LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(30); \
                 RETURN QUERY SELECT * FROM public.{table}; END $$"
            )))
            .execute(admin)
            .await
            .expect("create stall function");
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "CREATE VIEW {schema}.{table} AS SELECT * FROM {schema}.stall_{table}()"
            )))
            .execute(admin)
            .await
            .expect("create stall view");
        }
        let search_path = format!("{schema},public");
        let opts = sqlx::postgres::PgConnectOptions::from_str(&url)
            .expect("parse DATABASE_URL")
            .options([
                ("search_path", search_path.as_str()),
                ("statement_timeout", "1000"),
            ]);
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(4)
            .acquire_timeout(std::time::Duration::from_secs(30))
            .connect_with(opts)
            .await
            .expect("connect outage pool");
        Some(Self {
            pool,
            admin: admin.clone(),
            schema,
        })
    }

    /// Close the pool and drop the schema.
    pub(crate) async fn end(self) {
        self.pool.close().await;
        let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
            "DROP SCHEMA IF EXISTS {} CASCADE",
            self.schema
        )))
        .execute(&self.admin)
        .await;
    }
}

pub(crate) use admin_gate::assert_admin_routes_refuse_repo_scoped_tokens;

// ---------------------------------------------------------------------------
// #4642: metric capture for async, DB-backed tests.
// ---------------------------------------------------------------------------

/// One captured metric: name, labels, value.
pub type CapturedMetric = (
    String,
    Vec<(String, String)>,
    metrics_util::debugging::DebugValue,
);

/// Run `body` to completion on a current-thread runtime under a local
/// `DebuggingRecorder` and return its output with every metric it recorded.
/// Current-thread so tasks the body spawns (and awaits) record on the same
/// thread, which is the only thread a local recorder sees.
pub fn capture_metrics<F, Fut, T>(body: F) -> (T, Vec<CapturedMetric>)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let recorder = metrics_util::debugging::DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let out = metrics::with_local_recorder(&recorder, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build current-thread runtime")
            .block_on(body())
    });
    let captured = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .map(|(ck, _, _, value)| {
            let (_kind, key) = ck.into_parts();
            let name = key.name().to_string();
            let labels = key
                .into_parts()
                .1
                .into_iter()
                .map(|l| (l.key().to_string(), l.value().to_string()))
                .collect();
            (name, labels, value)
        })
        .collect();
    (out, captured)
}

/// The captured metric named `name` whose labels are exactly `labels`.
pub fn captured_metric<'a>(
    captured: &'a [CapturedMetric],
    name: &str,
    labels: &[(&str, &str)],
) -> Option<&'a metrics_util::debugging::DebugValue> {
    captured.iter().find_map(|(n, l, v)| {
        let same = l.len() == labels.len()
            && labels
                .iter()
                .all(|(k, val)| l.iter().any(|(lk, lv)| lk == k && lv == val));
        (n == name && same).then_some(v)
    })
}

/// A minimal npm tarball (`package/package.json` naming `name`@`version`), as
/// `npm pack` lays it out. The generic upload finalizes a `.tgz` at an npm
/// layout path from it (#5254), so a fixture standing in for a published
/// tarball must be a real one.
pub fn npm_tarball(name: &str, version: &str) -> Vec<u8> {
    use std::io::Write;
    let package_json = serde_json::json!({ "name": name, "version": version }).to_string();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    {
        let mut builder = tar::Builder::new(&mut gz);
        let mut header = tar::Header::new_gnu();
        header.set_path("package/package.json").unwrap();
        header.set_size(package_json.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, package_json.as_bytes()).unwrap();
        builder.finish().unwrap();
    }
    gz.flush().unwrap();
    gz.finish().unwrap()
}

/// Peers for the #5625 tests around `artifact_id` of `repo_id` (labelled
/// `stage=qa` by the caller): one peer per `(sync_enabled, manual)` entry,
/// each subscribed to the repository (by hand, or by the policy) and holding
/// the artifact (a completed push) plus an old delete a restore cancelled. The
/// policy is scoped to all the peers and replicates only `stage=prod`.
pub struct ManualPeerFixture {
    pub pool: PgPool,
    pub user_id: Uuid,
    pub repo_id: Uuid,
    pub artifact_id: Uuid,
    pub policy_id: Uuid,
    pub peers: Vec<Uuid>,
}

pub(crate) async fn setup_manual_peer_fixture(
    pool: PgPool,
    user_id: Uuid,
    repo_id: Uuid,
    artifact_id: Uuid,
    subscriptions: &[(bool, bool)],
) -> ManualPeerFixture {
    let tag = Uuid::new_v4().simple().to_string();
    let mut peers = Vec::new();
    for _ in subscriptions {
        peers.push(register_test_peer(&pool, "label-5625", &tag).await);
    }
    let policy_id: Uuid = sqlx::query_scalar(
        "INSERT INTO sync_policies \
             (name, repo_selector, peer_selector, artifact_filter, precedence) \
         VALUES ($1, $2, $3, $4, 0) RETURNING id",
    )
    .bind(format!("label-5625-{tag}"))
    .bind(serde_json::json!({ "match_repos": [repo_id] }))
    .bind(serde_json::json!({ "match_peers": peers }))
    .bind(serde_json::json!({ "match_tags": { "stage": "prod" } }))
    .fetch_one(&pool)
    .await
    .expect("policy");
    for (peer, (enabled, manual)) in peers.iter().zip(subscriptions) {
        sqlx::query(
            "INSERT INTO peer_repo_subscriptions \
                 (peer_instance_id, repository_id, sync_enabled, replication_mode, policy_id) \
             VALUES ($1, $2, $3, 'push', $4)",
        )
        .bind(peer)
        .bind(repo_id)
        .bind(enabled)
        .bind(if *manual { None } else { Some(policy_id) })
        .execute(&pool)
        .await
        .expect("subscribe");
        sqlx::query(
            "INSERT INTO sync_tasks (peer_instance_id, artifact_id, task_type, status, completed_at) \
             VALUES ($1, $2, 'push', 'completed', NOW()), \
                    ($1, $2, 'delete', 'cancelled', NOW()) \
             ON CONFLICT (peer_instance_id, artifact_id, task_type) DO UPDATE SET \
                 status = EXCLUDED.status, completed_at = EXCLUDED.completed_at",
        )
        .bind(peer)
        .bind(artifact_id)
        .execute(&pool)
        .await
        .expect("replicated, with an old cancelled delete");
        sqlx::query(
            "UPDATE sync_tasks SET error_message = 'superseded by artifact restore', \
                 retry_count = 2 \
             WHERE peer_instance_id = $1 AND task_type = 'delete'",
        )
        .bind(peer)
        .execute(&pool)
        .await
        .expect("stale cancelled delete");
    }
    ManualPeerFixture {
        pool,
        user_id,
        repo_id,
        artifact_id,
        policy_id,
        peers,
    }
}

impl ManualPeerFixture {
    /// Per peer: `(push status, delete status, delete error, delete retries)`.
    pub(crate) async fn task_states(&self) -> Vec<(String, String, Option<String>, i32)> {
        let mut states = Vec::new();
        for peer in &self.peers {
            let push: String = sqlx::query_scalar(
                "SELECT status::TEXT FROM sync_tasks \
                 WHERE peer_instance_id = $1 AND artifact_id = $2 AND task_type = 'push'",
            )
            .bind(peer)
            .bind(self.artifact_id)
            .fetch_one(&self.pool)
            .await
            .expect("push row");
            let (delete, error, retries): (String, Option<String>, i32) = sqlx::query_as(
                "SELECT status::TEXT, error_message, retry_count FROM sync_tasks \
                 WHERE peer_instance_id = $1 AND artifact_id = $2 AND task_type = 'delete'",
            )
            .bind(peer)
            .bind(self.artifact_id)
            .fetch_one(&self.pool)
            .await
            .expect("delete row");
            states.push((push, delete, error, retries));
        }
        states
    }

    pub(crate) async fn teardown(&self) {
        let _ = sqlx::query("DELETE FROM sync_tasks WHERE peer_instance_id = ANY($1)")
            .bind(&self.peers)
            .execute(&self.pool)
            .await;
        let _ = sqlx::query("DELETE FROM peer_repo_subscriptions WHERE peer_instance_id = ANY($1)")
            .bind(&self.peers)
            .execute(&self.pool)
            .await;
        let _ = sqlx::query("DELETE FROM sync_policies WHERE id = $1")
            .bind(self.policy_id)
            .execute(&self.pool)
            .await;
        let _ = sqlx::query("DELETE FROM peer_instances WHERE id = ANY($1)")
            .bind(&self.peers)
            .execute(&self.pool)
            .await;
    }
}

/// The expected task states after a label write that leaves the artifact
/// outside the policy (`stage=qa`, policy wants `stage=prod`), for peers
/// subscribed (manual enabled, manual disabled, policy-managed).
pub fn expected_after_label_write_5625() -> Vec<(String, String, Option<String>, i32)> {
    let kept = (
        "completed".to_string(),
        "cancelled".to_string(),
        Some("superseded by artifact restore".to_string()),
        2,
    );
    vec![
        kept.clone(),
        kept,
        ("completed".to_string(), "pending".to_string(), None, 0),
    ]
}

/// Run DDL on a table that other tests use at the same time, in one
/// transaction.
///
/// While a table lock waits, every later statement on the table waits behind
/// it. One of them may be what another test needs before it ends the very
/// transaction the lock waits for, a deadlock Postgres cannot see (#6972). So
/// the wait is given up after a moment and begun again, as in the migrations
/// that alter `artifacts`.
pub(crate) async fn run_test_ddl(pool: &PgPool, statements: &[String]) {
    const ATTEMPTS: usize = 200;
    for attempt in 1.. {
        let ran: Result<(), sqlx::Error> = async {
            let mut tx = pool.begin().await?;
            sqlx::query("SET LOCAL lock_timeout = '500ms'")
                .execute(&mut *tx)
                .await?;
            for sql in statements {
                sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                    .execute(&mut *tx)
                    .await?;
            }
            tx.commit().await
        }
        .await;
        let Err(e) = ran else { return };
        // 55P03 lock_not_available: the wait ran past `lock_timeout`.
        let gave_up = e.as_database_error().and_then(|d| d.code()).as_deref() == Some("55P03");
        assert!(gave_up && attempt < ATTEMPTS, "{statements:?}: {e}");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// Drop a trigger, and its function, that a test put on a shared table
/// (#5647).
///
/// A bare `DROP TRIGGER` opens the table with `AccessShareLock` and only then
/// asks for the `AccessExclusiveLock` it needs, so two tests dropping their
/// triggers from the same table at once can each hold the weak lock the
/// other's upgrade waits for, and Postgres aborts one of them with 40P01.
/// Taking the exclusive lock first, in the same transaction, makes them queue.
pub(crate) async fn drop_test_trigger(pool: &PgPool, table: &str, trigger: &str, function: &str) {
    let statements = [
        format!("LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"),
        format!("DROP TRIGGER IF EXISTS {trigger} ON {table}"),
        format!("DROP FUNCTION IF EXISTS {function}()"),
    ];
    run_test_ddl(pool, &statements).await;
}

/// Install an `INSERT OR UPDATE` row trigger on `artifacts`, fired at
/// `timing` (`"BEFORE"` or `"AFTER"`), that runs the PL/pgSQL `body` for the
/// row whose SHA-256 is `checksum_sha256` (#4892, #5399). A test uses it to
/// park one publish inside its publishing transaction, while it holds the
/// per-key publish lock, without delaying any other artifact. An `AFTER`
/// trigger parks it with its row already in the unique index, so a competing
/// insert of the same path waits for it instead of committing first. Returns
/// the trigger's name, which is also its function's: remove both with
/// [`drop_test_trigger`] on `artifacts`.
pub(crate) async fn install_artifact_row_fault(
    pool: &sqlx::PgPool,
    suffix: &str,
    checksum_sha256: &str,
    timing: &str,
    body: &str,
) -> String {
    let func = format!("ak_test_artifact_fault_{suffix}");
    let statements = [
        format!(
            "CREATE OR REPLACE FUNCTION {func}() RETURNS trigger AS $$ \
             BEGIN \
               IF NEW.checksum_sha256 = '{checksum_sha256}' THEN {body} END IF; \
               RETURN NEW; \
             END; \
             $$ LANGUAGE plpgsql"
        ),
        format!(
            "CREATE TRIGGER {func} {timing} INSERT OR UPDATE ON artifacts \
             FOR EACH ROW EXECUTE FUNCTION {func}()"
        ),
    ];
    run_test_ddl(pool, &statements).await;
    func
}

// In a `#[cfg(test)]` module (this whole file is test-only anyway) so the
// #1315 token-mint surface gate, which skips test modules, does not count the
// API-token mint below as a production endpoint.
#[cfg(test)]
mod admin_gate {
    use super::*;

    /// Router-level check for instance-wide admin listings gated by
    /// [`AuthExtension::require_unscoped_admin`] (#4273, #4550): every route in
    /// `routes`, sent through the full router, answers 401 anonymous, 403 to a
    /// non-admin JWT, 200 to an admin JWT and to an unrestricted admin API token,
    /// and 403 to a repository-scoped admin API token and a repository-scoped
    /// admin JWT. Creates and removes its own admin user and tokens.
    pub(crate) async fn assert_admin_routes_refuse_repo_scoped_tokens(
        fx: &Fixture,
        routes: &[&str],
    ) {
        async fn statuses(
            state: &SharedState,
            routes: &[&str],
            cred: Option<&str>,
        ) -> Vec<StatusCode> {
            let mut out = Vec::new();
            for uri in routes {
                let mut req = get(uri.to_string());
                if let Some(c) = cred {
                    req.headers_mut().insert(
                        "authorization",
                        c.parse::<axum::http::HeaderValue>().expect("auth header"),
                    );
                }
                let (status, _) = send(crate::api::routes::create_router(state.clone()), req).await;
                out.push(status);
            }
            out
        }

        let (admin_id, _) = create_user(&fx.pool).await;
        sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
            .bind(admin_id)
            .execute(&fx.pool)
            .await
            .expect("promote admin");

        let auth_service = crate::services::auth_service::AuthService::new(
            fx.state.db.clone(),
            Arc::new(fx.state.config.clone()),
        );
        // Admin-owned API tokens carrying the `admin` scope: one unrestricted,
        // one pinned to the fixture repository through `api_token_repositories`.
        let (open_token, _) = auth_service
            .generate_api_token(admin_id, "gate-open", vec!["admin".into()], None)
            .await
            .expect("mint unrestricted admin token");
        let (pinned_token, pinned_id) = auth_service
            .generate_api_token(admin_id, "gate-pinned", vec!["admin".into()], None)
            .await
            .expect("mint repo-scoped admin token");
        sqlx::query("INSERT INTO api_token_repositories (token_id, repo_id) VALUES ($1, $2)")
            .bind(pinned_id)
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("pin token to the fixture repository");
        // A repository-scoped JWT for the same admin.
        let admin_user = sqlx::query_as::<_, User>("SELECT * FROM users WHERE id = $1")
            .bind(admin_id)
            .fetch_one(&fx.pool)
            .await
            .expect("load admin");
        let scoped_jwt = auth_service
            .generate_tokens_with_repo_scope(&admin_user, Some(vec![fx.repo_id]))
            .expect("mint repo-scoped JWT")
            .access_token;

        let user_bearer = bearer_for(&fx.state, fx.user_id).await;
        let admin_bearer = bearer_for(&fx.state, admin_id).await;

        let anonymous = statuses(&fx.state, routes, None).await;
        let non_admin = statuses(&fx.state, routes, Some(&user_bearer)).await;
        let admin = statuses(&fx.state, routes, Some(&admin_bearer)).await;
        let open = statuses(&fx.state, routes, Some(&format!("Bearer {open_token}"))).await;
        let pinned = statuses(&fx.state, routes, Some(&format!("Bearer {pinned_token}"))).await;
        let scoped = statuses(&fx.state, routes, Some(&format!("Bearer {scoped_jwt}"))).await;

        let _ = sqlx::query("DELETE FROM api_tokens WHERE user_id = $1")
            .bind(admin_id)
            .execute(&fx.pool)
            .await;
        cleanup_user(&fx.pool, admin_id).await;

        let all = |s: StatusCode| vec![s; routes.len()];
        assert_eq!(
            anonymous,
            all(StatusCode::UNAUTHORIZED),
            "anonymous {routes:?}"
        );
        assert_eq!(
            non_admin,
            all(StatusCode::FORBIDDEN),
            "non-admin JWT {routes:?}"
        );
        assert_eq!(admin, all(StatusCode::OK), "admin JWT {routes:?}");
        assert_eq!(
            open,
            all(StatusCode::OK),
            "unrestricted admin API token {routes:?}"
        );
        assert_eq!(
            pinned,
            all(StatusCode::FORBIDDEN),
            "repo-pinned admin API token {routes:?}"
        );
        assert_eq!(
            scoped,
            all(StatusCode::FORBIDDEN),
            "repo-scoped admin JWT {routes:?}"
        );
    }
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod poll_tests {
    use super::*;

    /// #5922: a row written after the old fixed ~2s window is still found
    #[tokio::test]
    async fn audit_row_eventually_waits_for_a_row_that_lands_late_5922() {
        let Some(pool) = try_pool().await else {
            return;
        };
        let resource_id = Uuid::new_v4();
        let writer = tokio::spawn({
            let pool = pool.clone();
            async move {
                tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                sqlx::query(
                    "INSERT INTO audit_log (action, resource_type, resource_id, details, correlation_id) \
                     VALUES ('POLL_TEST_LATE_ROW', 'test', $1, '{\"late\": true}', $2)",
                )
                .bind(resource_id)
                .bind(Uuid::new_v4().to_string())
                .execute(&pool)
                .await
                .expect("insert late audit row");
            }
        });

        let row = audit_row_eventually(&pool, resource_id, "POLL_TEST_LATE_ROW").await;
        writer.await.expect("late writer");
        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(resource_id)
            .execute(&pool)
            .await;

        assert_eq!(row.user_id, None);
        assert_eq!(row.resource_type, "test");
        assert_eq!(row.details["late"], true);
    }
}

tokio::task_local! {
    /// The counter of the request a checkout belongs to, set by
    /// [`AcquireCounter::scoped`] (#6318).
    static ACQUIRE_SCOPE: AcquireCounter;
}

/// Pool checkouts counted by [`counting_pool`] (#6318), split by whether the
/// checkout was made by the task running [`AcquireCounter::scoped`] (the
/// request itself) or by a detached task it spawned.
///
/// sqlx runs `before_acquire` / `after_connect` inside the acquiring task's
/// own `acquire()` future, so a task-local tells the two apart. Detached work
/// (the fire-and-forget audit insert, `tokio::spawn`ed after the commit) races
/// the end of the request: counting it made the request count 11 on one host
/// and 12 on another. Those checkouts are kept apart in `detached`.
#[derive(Clone, Default)]
pub struct AcquireCounter {
    scoped: Arc<std::sync::atomic::AtomicUsize>,
    detached: Arc<std::sync::atomic::AtomicUsize>,
    sites: Arc<std::sync::Mutex<Vec<String>>>,
}

impl AcquireCounter {
    /// Run `fut` as the request whose checkouts are counted, and return its
    /// output with the number of checkouts it made on its own task.
    pub(crate) async fn scoped<F: std::future::Future>(&self, fut: F) -> (F::Output, usize) {
        let before = self.scoped.load(std::sync::atomic::Ordering::SeqCst);
        let out = ACQUIRE_SCOPE.scope(self.clone(), fut).await;
        let after = self.scoped.load(std::sync::atomic::Ordering::SeqCst);
        (out, after - before)
    }

    /// Checkouts made outside any [`Self::scoped`] request (detached tasks,
    /// fixture setup).
    pub fn detached(&self) -> usize {
        self.detached.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// With `AK_TEST_TRACE_ACQUIRES=1`, the backend frames of every checkout
    /// so far, tagged `request` or `detached` (diagnostics only).
    pub fn sites(&self) -> Vec<String> {
        self.sites.lock().unwrap().clone()
    }

    fn record(&self) {
        let in_scope = ACQUIRE_SCOPE
            .try_with(|scope| Arc::ptr_eq(&scope.scoped, &self.scoped))
            .unwrap_or(false);
        let (counter, tag) = if in_scope {
            (&self.scoped, "request")
        } else {
            (&self.detached, "detached")
        };
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if std::env::var_os("AK_TEST_TRACE_ACQUIRES").is_some() {
            let trace = std::backtrace::Backtrace::force_capture().to_string();
            let frames: Vec<&str> = trace
                .lines()
                .map(str::trim)
                .filter(|l| {
                    l.contains("artifact_keeper_backend::") && !l.contains("test_db_helpers")
                })
                .map(|l| l.split_once(": ").map_or(l, |(_, f)| f))
                .take(4)
                .collect();
            self.sites
                .lock()
                .unwrap()
                .push(format!("[{tag}] {}", frames.join(" <- ")));
        }
    }
}

/// A pool on the test database that counts every checkout (#6318): an idle
/// connection handed out runs `before_acquire`, a new one `after_connect`, so
/// each acquire increments the counter exactly once (in the acquiring task,
/// which is what lets [`AcquireCounter::scoped`] attribute it). Used to pin how many
/// times one upload goes back to the pool, the per-upload connection demand
/// that sets the concurrency limit under a small pool.
pub(crate) async fn counting_pool(max_connections: u32) -> Option<(PgPool, AcquireCounter)> {
    // The shared probe (skip or fail on an unreachable database).
    try_pool().await?;
    let url = crate::testing::require_db_url()?;
    let counter = AcquireCounter::default();
    let on_acquire = counter.clone();
    let on_connect = counter.clone();
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(max_connections)
        .acquire_timeout(std::time::Duration::from_secs(30))
        .before_acquire(move |_, _| {
            on_acquire.record();
            Box::pin(async { Ok(true) })
        })
        .after_connect(move |_, _| {
            on_connect.record();
            Box::pin(async { Ok(()) })
        })
        .connect(&url)
        .await
        .expect("counting pool");
    Some((pool, counter))
}

impl Fixture {
    /// [`Fixture::setup`] whose state runs on a [`counting_pool`] (#6318).
    pub(crate) async fn setup_counting(
        repo_type: &str,
        format: &str,
    ) -> Option<(Self, AcquireCounter)> {
        let (pool, counter) = counting_pool(4).await?;
        let (user_id, username) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_repo(&pool, repo_type, format).await;
        grant_repo_access(&pool, repo_id, user_id).await;
        let state = build_state(pool.clone(), storage_dir.to_str().unwrap());
        Some((
            Self {
                pool,
                user_id,
                username,
                repo_id,
                repo_key,
                storage_dir,
                state,
            },
            counter,
        ))
    }
}

/// A write fault on one table for rows that name `marker` (#6383): a
/// `BEFORE INSERT OR UPDATE` trigger that raises when the row's `column`, as
/// text, contains it. Rows of other tests never carry the marker, so the
/// shared test database is unaffected. Call [`WriteFault::remove`] when done.
pub(crate) struct WriteFault {
    pool: PgPool,
    table: &'static str,
    name: String,
}

pub(crate) async fn install_write_fault(
    pool: &PgPool,
    table: &'static str,
    column: &'static str,
    marker: &str,
) -> WriteFault {
    let name = format!("ak_test_fault_{}", Uuid::new_v4().simple());
    let function = format!(
        "CREATE FUNCTION {name}() RETURNS trigger LANGUAGE plpgsql AS $f$ BEGIN \
         IF NEW.{column}::text LIKE '%{marker}%' THEN \
         RAISE EXCEPTION 'injected {table} write fault'; END IF; RETURN NEW; END $f$"
    );
    sqlx::query(sqlx::AssertSqlSafe(function))
        .execute(pool)
        .await
        .expect("create fault function");
    let trigger = format!(
        "CREATE TRIGGER {name} BEFORE INSERT OR UPDATE ON {table} \
         FOR EACH ROW EXECUTE FUNCTION {name}()"
    );
    sqlx::query(sqlx::AssertSqlSafe(trigger))
        .execute(pool)
        .await
        .expect("create fault trigger");
    WriteFault {
        pool: pool.clone(),
        table,
        name,
    }
}

impl WriteFault {
    pub(crate) async fn remove(self) {
        drop_test_trigger(&self.pool, self.table, &self.name, &self.name).await;
    }
}

// ---------------------------------------------------------------------------
// Publish races (#6972)
// ---------------------------------------------------------------------------

/// Advisory-lock key of the publish races. They run one at a time: each puts a
/// trigger on `artifacts`, and the table lock that takes waits for the
/// transaction another race keeps open on purpose.
const PUBLISH_RACE_TEST_LOCK_KEY: i64 = 0x5052_6972; // "PR" + issue #6972

/// How long a publish race waits for any one of its steps.
const RACE_STEP_BOUND: std::time::Duration = std::time::Duration::from_secs(30);

/// One publish of a race: its request, and the body of every artifact row it
/// commits, in the order it inserts them.
pub(crate) type RacingPublish = (Request<Body>, Vec<Bytes>);

/// `gzip`, a gzip file, stamped with a modification time of the publisher's
/// own: other bytes, the same content.
pub(crate) fn gzip_by(publisher: &str, mut gzip: Vec<u8>) -> Bytes {
    gzip[4] = publisher.len() as u8;
    gzip.into()
}

/// How the second publish of a coordinate must end.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SecondPublish {
    /// Refused with 409.
    Refused,
    /// Accepted, and what the coordinate holds afterwards.
    Replaces,
}

/// Two servers on one database and one storage directory, each with a pool of
/// its own, whose sessions carry the server's name.
struct RacingServers {
    /// The test's own connections, neither server's.
    pool: PgPool,
    names: [String; 2],
    routers: [Router; 2],
    user_id: Uuid,
    repo_id: Uuid,
    repo_key: String,
    storage_dir: PathBuf,
}

type Publishing = tokio::task::JoinHandle<(StatusCode, Bytes)>;

impl RacingServers {
    async fn start(format: &str, router: fn() -> Router<SharedState>) -> Option<Self> {
        let pool = try_pool().await?;
        let options: sqlx::postgres::PgConnectOptions = crate::testing::require_db_url()?
            .parse()
            .expect("parse DATABASE_URL");
        let (user_id, username) = create_user(&pool).await;
        let (repo_id, repo_key, storage_dir) = create_repo(&pool, "local", format).await;
        let tag = &repo_id.simple().to_string()[..12];
        let names = ["first", "second"].map(|which| format!("ak-race-{tag}-{which}"));
        let routers = names.each_ref().map(|name| {
            let pool = sqlx::postgres::PgPoolOptions::new()
                .max_connections(3)
                .connect_lazy_with(options.clone().application_name(name));
            let state = build_state(pool, storage_dir.to_str().unwrap());
            router_with_auth(router(), state, admin_auth(user_id, &username))
        });
        Some(Self {
            pool,
            names,
            routers,
            user_id,
            repo_id,
            repo_key,
            storage_dir,
        })
    }

    fn publish(&self, server: usize, request: Request<Body>) -> Publishing {
        tokio::spawn(send(self.routers[server].clone(), request))
    }

    /// Make the insert of the row that records `body` run `sql` first or, with
    /// `"AFTER"`, last. Remove it with [`drop_test_trigger`].
    async fn on_insert_of(&self, body: &Bytes, timing: &str, sql: &str) -> String {
        let suffix = self.repo_id.simple().to_string();
        let sha = super::proxy_helpers::sha256_hex(body);
        install_artifact_row_fault(&self.pool, &suffix, &sha, timing, sql).await
    }

    /// Wait until a session of `server` waits for a lock (with `advisory`, for
    /// an advisory one) or its publish has finished: `Ok(true)` when it waits.
    async fn waits_or_finishes(
        &self,
        server: usize,
        publishing: &Publishing,
        advisory: bool,
    ) -> Result<bool, String> {
        let deadline = std::time::Instant::now() + RACE_STEP_BOUND;
        while std::time::Instant::now() < deadline {
            if publishing.is_finished() {
                return Ok(false);
            }
            let waits: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity \
                 WHERE application_name = $1 AND wait_event_type = 'Lock' \
                   AND (wait_event = 'advisory' OR NOT $2))",
            )
            .bind(&self.names[server])
            .bind(advisory)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| format!("could not look for a waiting session: {e}"))?;
            if waits {
                return Ok(true);
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        Err(format!(
            "{} neither waited for a lock nor finished within {RACE_STEP_BOUND:?}",
            self.names[server]
        ))
    }

    async fn finish(
        &self,
        server: usize,
        publishing: Publishing,
    ) -> Result<(StatusCode, Bytes), String> {
        match tokio::time::timeout(RACE_STEP_BOUND, publishing).await {
            Ok(Ok(answer)) => Ok(answer),
            Ok(Err(e)) => Err(format!("{} failed: {e}", self.names[server])),
            Err(_) => Err(format!(
                "{} did not finish within {RACE_STEP_BOUND:?}",
                self.names[server]
            )),
        }
    }

    /// The SHA-256 of the bytes stored at `storage_key`, or why there are none.
    async fn stored_sha(&self, storage_key: &str) -> String {
        let storage = crate::storage::filesystem::FilesystemStorage::new(&self.storage_dir);
        match crate::storage::StorageBackend::get(&storage, storage_key).await {
            Ok(bytes) => super::proxy_helpers::sha256_hex(&bytes),
            Err(e) => format!("no object ({e})"),
        }
    }

    /// Path, recorded SHA-256 and stored SHA-256 of every row, trashed ones
    /// only with `trashed`.
    async fn rows(&self, trashed: bool) -> Vec<(String, String, String)> {
        let rows: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT path, checksum_sha256, storage_key FROM artifacts \
             WHERE repository_id = $1 AND (is_deleted = false OR $2) ORDER BY path",
        )
        .bind(self.repo_id)
        .bind(trashed)
        .fetch_all(&self.pool)
        .await
        .expect("read the rows of a race");
        let mut found = Vec::new();
        for (path, recorded, storage_key) in rows {
            let stored = self.stored_sha(&storage_key).await;
            found.push((path, recorded, stored));
        }
        found
    }

    /// End both servers' sessions, stuck ones too, and remove every trace.
    async fn stop(self) {
        let _ = sqlx::query(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity \
             WHERE application_name = ANY($1)",
        )
        .bind(&self.names[..])
        .execute(&self.pool)
        .await;
        cleanup(&self.pool, self.repo_id, self.user_id).await;
        let _ = std::fs::remove_dir_all(&self.storage_dir);
    }
}

/// Race two publishes of one coordinate through a format's real router: the
/// first is accepted, the second is refused with 409, and every live row names
/// the bytes stored for it (#6972).
///
/// `publish(repo_key, publisher)` builds the request of the publisher `"first"`
/// or `"second"`; the two must carry different bytes.
pub(crate) async fn assert_publish_race(
    format: &str,
    router: fn() -> Router<SharedState>,
    publish: impl Fn(&str, &str) -> RacingPublish,
) {
    publish_race(format, router, SecondPublish::Refused, publish).await;
}

/// [`assert_publish_race`] for a format in which a second publish replaces the
/// first: both are accepted, and the second one's row and bytes stay.
pub(crate) async fn assert_republish_race(
    format: &str,
    router: fn() -> Router<SharedState>,
    publish: impl Fn(&str, &str) -> RacingPublish,
) {
    publish_race(format, router, SecondPublish::Replaces, publish).await;
}

/// The first publish stops right after its first row insert, with its
/// transaction open. The second runs on a server of its own, and once it waits
/// for a lock, or has finished, the first goes on and commits.
async fn publish_race(
    format: &str,
    router: fn() -> Router<SharedState>,
    second_ends: SecondPublish,
    publish: impl Fn(&str, &str) -> RacingPublish,
) {
    let _one_race = serial_lock_session(PUBLISH_RACE_TEST_LOCK_KEY).await;
    let Some(servers) = RacingServers::start(format, router).await else {
        return;
    };
    let (first, first_bodies) = publish(&servers.repo_key, "first");
    let (second, second_bodies) = publish(&servers.repo_key, "second");

    // The trigger that stops the first publish waits for a lock this session
    // holds. Ending the session lets it go on.
    let gate_key = servers.repo_id.as_u64_pair().1 as i64;
    let mut gate = serial_lock_session(gate_key).await;
    let stop_here = format!("PERFORM pg_advisory_xact_lock({gate_key});");
    let trigger = servers
        .on_insert_of(&first_bodies[0], "AFTER", &stop_here)
        .await;
    let raced = async {
        let first = servers.publish(0, first);
        if !servers.waits_or_finishes(0, &first, true).await? {
            let (status, body) = servers.finish(0, first).await?;
            let body = String::from_utf8_lossy(&body).into_owned();
            return Err(format!(
                "the first publish answered {status} ({body}) without a row insert to stop at"
            ));
        }
        let second = servers.publish(1, second);
        servers.waits_or_finishes(1, &second, false).await?;
        drop(gate.take());
        Ok([
            servers.finish(0, first).await?,
            servers.finish(1, second).await?,
        ])
    }
    .await;
    // Everything the test put into the database goes before the first panic.
    drop(gate.take());
    drop_test_trigger(&servers.pool, "artifacts", &trigger, &trigger).await;
    let live = servers.rows(false).await;
    servers.stop().await;

    let answers = raced.unwrap_or_else(|stuck| panic!("{format}: {stuck}"));
    let answered = answers
        .each_ref()
        .map(|(status, body)| format!("{status} {}", String::from_utf8_lossy(body)));
    let shas = [first_bodies, second_bodies].map(|bodies| {
        let mut shas: Vec<String> = bodies
            .iter()
            .map(super::proxy_helpers::sha256_hex)
            .collect();
        shas.sort();
        shas
    });
    let whose = |sha: &String| match shas.each_ref().map(|shas| shas.contains(sha)) {
        [true, _] => "the first publish's bytes".to_string(),
        [_, true] => "the second publish's bytes".to_string(),
        _ => sha.clone(),
    };
    for (path, recorded, stored) in &live {
        assert_eq!(
            recorded,
            stored,
            "{format}: the stored bytes do not match the row. The row of {path} names {}, \
             storage holds {}. The publishes answered {answered:?}",
            whose(recorded),
            whose(stored),
        );
    }
    let mut live: Vec<String> = live.into_iter().map(|(_, recorded, _)| recorded).collect();
    live.sort();
    let [first_shas, second_shas] = shas;
    let (expected, second_is_right) = match second_ends {
        SecondPublish::Refused => (first_shas, answers[1].0 == StatusCode::CONFLICT),
        SecondPublish::Replaces => (second_shas, answers[1].0.is_success()),
    };
    assert_eq!(
        live, expected,
        "{format}: unexpected live rows. The publishes answered {answered:?}"
    );
    assert!(
        answers[0].0.is_success() && second_is_right,
        "{format}: unexpected answers {answered:?}"
    );
}

/// Trash a published artifact while another publish of its coordinate waits
/// for the publish lock, and check that the trashed row keeps its object
/// (#6972): a restore serves it.
///
/// The second publish must see no row before it waits, so the first one's row
/// is moved aside until then. `namespace` is the lock namespace of the format.
pub(crate) async fn assert_trash_during_publish_keeps_object(
    format: &str,
    router: fn() -> Router<SharedState>,
    namespace: &'static str,
    publish: impl Fn(&str, &str) -> RacingPublish,
) {
    let _one_race = serial_lock_session(PUBLISH_RACE_TEST_LOCK_KEY).await;
    let Some(servers) = RacingServers::start(format, router).await else {
        return;
    };
    let (first, first_bodies) = publish(&servers.repo_key, "first");
    let (second, _) = publish(&servers.repo_key, "second");
    let recorded = super::proxy_helpers::sha256_hex(&first_bodies[0]);
    let text = |e: sqlx::Error| e.to_string();
    let raced = async {
        let answer = servers.finish(0, servers.publish(0, first)).await?;
        let row: Option<(Uuid, String)> = sqlx::query_as(
            "SELECT id, storage_key FROM artifacts \
             WHERE repository_id = $1 AND checksum_sha256 = $2 AND is_deleted = false",
        )
        .bind(servers.repo_id)
        .bind(&recorded)
        .fetch_optional(&servers.pool)
        .await
        .map_err(text)?;
        let (id, storage_key) =
            row.ok_or_else(|| format!("the first publish left no row: {answer:?}"))?;

        let mut lock = servers.pool.begin().await.map_err(text)?;
        super::publish_lock::lock_publish_key(
            &mut lock,
            namespace,
            servers.repo_id,
            "filesystem",
            &storage_key,
        )
        .await
        .map_err(text)?;
        let update = |sql: &'static str| sqlx::query(sql).bind(id).execute(&servers.pool);
        update("UPDATE artifacts SET path = path || '~', name = name || '~' WHERE id = $1")
            .await
            .map_err(text)?;
        let second = servers.publish(1, second);
        let waited = servers.waits_or_finishes(1, &second, true).await?;
        update(
            "UPDATE artifacts SET path = RTRIM(path, '~'), name = RTRIM(name, '~'), \
             is_deleted = true WHERE id = $1",
        )
        .await
        .map_err(text)?;
        lock.rollback().await.map_err(text)?;
        let answer = servers.finish(1, second).await?;
        if !waited {
            return Err(format!("the second publish waited for no lock: {answer:?}"));
        }
        Ok(answer)
    }
    .await;
    let rows = servers.rows(true).await;
    servers.stop().await;

    let (status, body) = raced.unwrap_or_else(|stuck| panic!("{format}: {stuck}"));
    let answered = format!("{status} {}", String::from_utf8_lossy(&body));
    let [(_, names, stored)] = &rows[..] else {
        panic!("{format}: want one row, got {rows:?}; answered {answered}");
    };
    assert_eq!(
        names, stored,
        "{format}: the row names bytes that are not stored; the second publish answered {answered}"
    );
    assert_eq!(names, &recorded, "{format}: {answered}");
    assert_eq!(status, StatusCode::CONFLICT, "{format}: {answered}");
}

/// The answers of [`crate::error::AppError::Storage`], for
/// [`assert_refused_write_answers`].
pub(crate) const APP_STORAGE_ERRORS: [(StatusCode, bool, &str); 3] = [
    (StatusCode::INSUFFICIENT_STORAGE, false, "STORAGE_FULL"),
    (StatusCode::SERVICE_UNAVAILABLE, true, "STORAGE_UNAVAILABLE"),
    (StatusCode::INTERNAL_SERVER_ERROR, false, "STORAGE_ERROR"),
];

/// Publish through a format's real router into a store that refuses the write
/// to the final key: it is full, it is down, or no class covers the reason.
/// `want` is what the format answered before its publishes went through
/// `LockedPublish` (#6972): the status, whether it has a `Retry-After`, and
/// the body as [`error_code_or_text`] gives it.
pub(crate) async fn assert_refused_write_answers(
    format: &str,
    router: fn() -> Router<SharedState>,
    publish: impl Fn(&str, &str) -> RacingPublish,
    want: [(StatusCode, bool, &str); 3],
) {
    let Some(fx) = Fixture::setup("local", format).await else {
        return;
    };
    let mut answers = Vec::new();
    for message in [
        minio_quota_exceeded_error(),
        minio_unreachable_error(),
        "S3 request failed: access denied".to_string(),
    ] {
        let store = FailingStorage::new(message).staging_uploads();
        let state = route_repo_to_storage(&fx.pool, &fx.state, fx.repo_id, store).await;
        let app = router_with_auth(router(), state, make_auth(fx.user_id, &fx.username));
        let (request, _) = publish(&fx.repo_key, "first");
        let (status, body, headers) = send_with_headers(app, request).await;
        let retry_after = headers.contains_key(axum::http::header::RETRY_AFTER);
        answers.push((status, retry_after, error_code_or_text(&body)));
    }
    fx.teardown().await;
    let want = want.map(|(status, retry_after, said)| (status, retry_after, said.to_string()));
    assert_eq!(answers, want, "{format}");
}

/// The `code` of a JSON error body, or the whole of any other.
pub(crate) fn error_code_or_text(body: &[u8]) -> String {
    let json: Option<serde_json::Value> = serde_json::from_slice(body).ok();
    let code = json.and_then(|json| json["code"].as_str().map(str::to_string));
    code.unwrap_or_else(|| String::from_utf8_lossy(body).into_owned())
}

/// Publish as each of `publishers` in turn, the last one while the database
/// refuses its last artifact row. Returns what is left: every row, trashed
/// ones too, as [`RacingServers::rows`] has them, and every stored file.
async fn refuse_last_publish(
    format: &str,
    router: fn() -> Router<SharedState>,
    publishers: &[&str],
    publish: &impl Fn(&str, &str) -> RacingPublish,
) -> Option<(Vec<(String, String, String)>, Vec<PathBuf>)> {
    let _one_race = serial_lock_session(PUBLISH_RACE_TEST_LOCK_KEY).await;
    let servers = RacingServers::start(format, router).await?;
    let (last, earlier) = publishers.split_last().expect("a publisher");
    let mut answers = Vec::new();
    for publisher in earlier {
        let (request, _) = publish(&servers.repo_key, publisher);
        answers.push(servers.finish(0, servers.publish(0, request)).await);
    }
    let (request, bodies) = publish(&servers.repo_key, last);
    let refuse = "RAISE EXCEPTION 'injected artifacts insert fault';";
    let trigger = servers
        .on_insert_of(bodies.last().expect("a body"), "BEFORE", refuse)
        .await;
    answers.push(servers.finish(0, servers.publish(0, request)).await);
    drop_test_trigger(&servers.pool, "artifacts", &trigger, &trigger).await;
    let left = (servers.rows(true).await, files_below(&servers.storage_dir));
    servers.stop().await;

    let refused = answers.pop().expect("the last answer");
    assert!(
        matches!(&refused, Ok((status, _)) if status.is_server_error()),
        "{format}: the last publish answered {refused:?}"
    );
    for answer in answers {
        assert!(
            matches!(&answer, Ok((status, _)) if status.is_success()),
            "{format}: an earlier publish answered {answer:?}"
        );
    }
    Some(left)
}

/// A publish through a format's real router that the database refuses leaves
/// nothing behind: no row, and no object, also none that no row would have
/// named (#6972).
pub(crate) async fn assert_failed_publish_leaves_nothing(
    format: &str,
    router: fn() -> Router<SharedState>,
    publish: impl Fn(&str, &str) -> RacingPublish,
) {
    let Some((rows, files)) = refuse_last_publish(format, router, &["first"], &publish).await
    else {
        return;
    };
    assert!(
        rows.is_empty() && files.is_empty(),
        "{format}: a failed publish left rows {rows:?} and files {files:?}"
    );
}

/// For a format in which a second publish replaces the first: a second one
/// that the database refuses leaves the first row with its bytes, or neither
/// (#6972).
pub(crate) async fn assert_failed_republish_leaves_no_row_without_bytes(
    format: &str,
    router: fn() -> Router<SharedState>,
    publish: impl Fn(&str, &str) -> RacingPublish,
) {
    // The first publisher's bytes again leave the object as it was, so its row
    // comes back. Other bytes overwrite it, so the row must not.
    for (last, left) in [("first", 1), ("second", 0)] {
        let publishers = ["first", last];
        let Some((rows, files)) = refuse_last_publish(format, router, &publishers, &publish).await
        else {
            return;
        };
        let intact = rows.iter().all(|(_, recorded, stored)| recorded == stored);
        assert!(
            intact && (rows.len(), files.len()) == (left, left),
            "{format}: a failed republish of the {last} publisher's bytes left rows {rows:?} \
             and files {files:?}"
        );
    }
}

fn files_below(dir: &std::path::Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(files_below(&path));
        } else {
            files.push(path);
        }
    }
    files
}

/// Two hosted repositories of one format on one cloud backend, the second of
/// which takes promotions from the first (#6972).
pub(crate) struct PromotionPair {
    pub(crate) pool: PgPool,
    pub(crate) source_id: Uuid,
    pub(crate) source_key: String,
    target_id: Uuid,
    dirs: [PathBuf; 2],
    user_id: Uuid,
    app: Router,
    mem: Arc<MemStorage>,
}

impl PromotionPair {
    pub(crate) async fn start(format: &str, router: fn() -> Router<SharedState>) -> Option<Self> {
        let pool = try_pool().await?;
        let (user_id, username) = create_user(&pool).await;
        let (source_id, source_key, source_dir) = create_cloud_repo(&pool, format, user_id).await;
        let (target_id, _, target_dir) = create_cloud_repo(&pool, format, user_id).await;
        let (state, mem) = build_state_with_cloud(pool.clone(), "s3");
        Some(Self {
            pool,
            source_id,
            source_key,
            target_id,
            dirs: [source_dir, target_dir],
            user_id,
            app: router_with_auth(router(), state, make_auth(user_id, &username)),
            mem,
        })
    }

    pub(crate) async fn send(&self, request: Request<Body>) -> (StatusCode, Bytes) {
        send(self.app.clone(), request).await
    }

    /// Copy the source's row into the target as a promotion on a shared
    /// backend does: the copy names the source's own object.
    pub(crate) async fn promote(&self) {
        let copied = sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             SELECT $2, path, name, version, size_bytes, checksum_sha256, content_type, \
             storage_key FROM artifacts WHERE repository_id = $1",
        )
        .bind(self.source_id)
        .bind(self.target_id)
        .execute(&self.pool)
        .await
        .expect("copy the row");
        assert_eq!(copied.rows_affected(), 1, "the source holds one artifact");
    }

    /// Trash the source's artifact and, with `copy`, the promoted one.
    pub(crate) async fn trash(&self, copy: bool) {
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true \
             WHERE repository_id = $1 OR ($3 AND repository_id = $2)",
        )
        .bind(self.source_id)
        .bind(self.target_id)
        .bind(copy)
        .execute(&self.pool)
        .await
        .expect("trash the rows");
    }

    /// The SHA-256 each live row of the source records, with the object at its
    /// key.
    pub(crate) async fn live(&self) -> Vec<(String, Option<Bytes>)> {
        let rows: Vec<(String, String)> = sqlx::query_as(
            "SELECT checksum_sha256, storage_key FROM artifacts \
             WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(self.source_id)
        .fetch_all(&self.pool)
        .await
        .expect("read the source's rows");
        let objects = self.mem.objects.lock().unwrap();
        rows.into_iter()
            .map(|(recorded, key)| (recorded, objects.get(&key).cloned()))
            .collect()
    }

    pub(crate) async fn stop(self) {
        cleanup_member_repo(&self.pool, self.target_id, &self.dirs[1]).await;
        cleanup(&self.pool, self.source_id, self.user_id).await;
        let _ = std::fs::remove_dir_all(&self.dirs[0]);
    }
}

/// Publish a file, promote it on shared cloud storage, delete it and publish
/// it again: the promoted copy names the object too, but the key is still the
/// source's own (#6972).
pub(crate) async fn assert_republish_after_promotion(
    format: &str,
    router: fn() -> Router<SharedState>,
    publish: impl Fn(&str, &str) -> RacingPublish,
) {
    let Some(pair) = PromotionPair::start(format, router).await else {
        return;
    };
    let (request, bodies) = publish(&pair.source_key, "first");
    let (parts, body) = request.into_parts();
    let body = to_bytes(body, usize::MAX).await.expect("request body");
    let request = || Request::from_parts(parts.clone(), Body::from(body.clone()));
    let (first, _) = pair.send(request()).await;
    pair.promote().await;
    pair.trash(false).await;
    let (again, answer) = pair.send(request()).await;
    let live = pair.live().await;
    pair.stop().await;

    let answer = String::from_utf8_lossy(&answer);
    assert!(first.is_success(), "{format}: the first publish: {first}");
    assert_eq!(again, first, "{format}: published again: {answer}");
    let sha = super::proxy_helpers::sha256_hex(&bodies[0]);
    assert_eq!(live, [(sha, Some(bodies[0].clone()))], "{format}");
}

// ---------------------------------------------------------------------------
// GHSA-2f3m-rx6c-qp6f: republishing a trashed hosted release.
// ---------------------------------------------------------------------------

/// Every file under `dir` whose bytes equal `needle`.
pub fn stored_copies(dir: &std::path::Path, needle: &[u8]) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .flatten()
        .map(|e| {
            let path = e.path();
            if path.is_dir() {
                stored_copies(&path, needle)
            } else {
                usize::from(std::fs::read(&path).is_ok_and(|b| b == needle))
            }
        })
        .sum()
}

/// What a republish over a trashed release left behind.
#[derive(Debug)]
pub struct TrashedRepublish {
    /// The status of the swapped republish.
    pub status: StatusCode,
    /// Soft-deleted rows left in the repository.
    pub tombstones: i64,
    /// Stored files holding the original bytes.
    pub original_copies: usize,
    /// Stored files holding the swapped bytes.
    pub swapped_copies: usize,
}

impl TrashedRepublish {
    /// The swap was refused before anything was touched: 409, the tombstone
    /// is still restorable, and the stored object still holds its own bytes.
    pub fn assert_refused_untouched(&self) {
        assert_eq!(self.status, StatusCode::CONFLICT, "{self:?}");
        assert_eq!(
            self.tombstones, 1,
            "the tombstone stays restorable: {self:?}"
        );
        assert_eq!(
            self.original_copies, 1,
            "the trashed bytes are kept: {self:?}"
        );
        assert_eq!(
            self.swapped_copies, 0,
            "the swapped bytes are never stored: {self:?}"
        );
    }
}

/// Publish `original` through `router`, trash every artifact in the fixture
/// repository (a soft delete, as the trash does), then publish `swapped` to
/// the same coordinate and report what is left. `request` builds the publish
/// request for a body; `original` and `swapped` are the bytes the format
/// stores (the bytes compared on disk).
pub(crate) async fn republish_over_trashed_release(
    fx: &Fixture,
    router: fn() -> Router<SharedState>,
    request: &dyn Fn(&[u8]) -> Request<Body>,
    original: &[u8],
    swapped: &[u8],
) -> TrashedRepublish {
    republish_after_trash(fx, router, request, (original, swapped), false).await
}

/// [`republish_over_trashed_release`], with a storage GC pass between the
/// trash and the republish when `reclaim` is set, so the trash rows are gone
/// when `swapped` is published (GHSA-2f3m-rx6c-qp6f).
pub(crate) async fn republish_after_trash(
    fx: &Fixture,
    router: fn() -> Router<SharedState>,
    request: &dyn Fn(&[u8]) -> Request<Body>,
    (original, swapped): (&[u8], &[u8]),
    reclaim: bool,
) -> TrashedRepublish {
    let (status, body) = send(fx.router_with_auth(router()), request(original)).await;
    assert!(status.is_success(), "first publish: {status} {body:?}");
    sqlx::query("UPDATE artifacts SET is_deleted = true WHERE repository_id = $1")
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("trash");
    if reclaim {
        reclaim_trash(fx).await;
    }

    let (status, _) = send(fx.router_with_auth(router()), request(swapped)).await;
    let tombstones: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM artifacts WHERE repository_id = $1 AND is_deleted",
    )
    .bind(fx.repo_id)
    .fetch_one(&fx.pool)
    .await
    .expect("count tombstones");
    TrashedRepublish {
        status,
        tombstones,
        original_copies: stored_copies(&fx.storage_dir, original),
        swapped_copies: stored_copies(&fx.storage_dir, swapped),
    }
}

/// Run storage GC for the fixture repository with no trash retention (the
/// default), which hard-deletes its trash rows, and check that it did.
pub(crate) async fn reclaim_trash(fx: &Fixture) {
    crate::services::storage_gc_service::StorageGcService::new(
        fx.pool.clone(),
        fx.state.storage_registry.clone(),
    )
    .run_gc_for_repository(fx.repo_id, false)
    .await
    .expect("storage gc");
    let left: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM artifacts WHERE repository_id = $1 AND is_deleted",
    )
    .bind(fx.repo_id)
    .fetch_one(&fx.pool)
    .await
    .expect("count trash rows");
    assert_eq!(left, 0, "storage GC reclaimed every trash row");
}

/// Insert a live `artifacts` row `(name, version, path)` in `repo` whose
/// storage key is its path, with the given digest and size (the caller
/// stores the bytes). Returns its id.
pub(crate) async fn seed_live_row(
    pool: &PgPool,
    repo: Uuid,
    (name, version, path): (&str, &str, &str),
    checksum_sha256: &str,
    size_bytes: i64,
    content_type: &str,
) -> Uuid {
    sqlx::query_scalar(
        "INSERT INTO artifacts (repository_id, name, path, version, size_bytes, \
                                checksum_sha256, content_type, storage_key, is_deleted) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $3, false) RETURNING id",
    )
    .bind(repo)
    .bind(name)
    .bind(path)
    .bind(version)
    .bind(size_bytes)
    .bind(checksum_sha256)
    .bind(content_type)
    .fetch_one(pool)
    .await
    .expect("seed live row")
}

/// Seed a trashed release in `target_repo` at the source artifact's path,
/// under the SAME storage key a promotion copy writes (on a per-repository
/// filesystem backend the hosted key is identical in staging and release),
/// holding `trashed_bytes` in the target's storage. Returns that key.
pub(crate) async fn seed_trashed_twin(
    pool: &PgPool,
    target_repo: Uuid,
    target_storage: &Arc<dyn crate::storage::StorageBackend>,
    source_artifact: Uuid,
    trashed_bytes: &'static [u8],
) -> String {
    use sha2::{Digest, Sha256};
    let key: String = sqlx::query_scalar(
        "INSERT INTO artifacts (repository_id, name, path, version, size_bytes, \
             checksum_sha256, content_type, storage_key, is_deleted) \
         SELECT $1, name, path, version, $3, $4, content_type, storage_key, true \
         FROM artifacts WHERE id = $2 RETURNING storage_key",
    )
    .bind(target_repo)
    .bind(source_artifact)
    .bind(trashed_bytes.len() as i64)
    .bind(hex::encode(Sha256::digest(trashed_bytes)))
    .fetch_one(pool)
    .await
    .expect("seed trashed twin");
    target_storage
        .put(&key, Bytes::from_static(trashed_bytes))
        .await
        .expect("store trashed bytes");
    key
}

/// The bytes `storage` holds at `key`.
pub(crate) async fn stored_bytes(
    storage: &Arc<dyn crate::storage::StorageBackend>,
    key: &str,
) -> Bytes {
    storage.get(key).await.expect("read stored object")
}
