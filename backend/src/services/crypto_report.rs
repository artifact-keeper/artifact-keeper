//! The `crypto` block of `/health` (#6733): which TLS key exchange groups
//! each outbound TLS path actually offers, and whether that includes a
//! post-quantum group (X25519MLKEM768 and its relatives).
//!
//! The backend has three independent TLS stacks for its outbound connections,
//! and they do not share a configuration:
//!
//! * **rustls, process default provider**: Redis and sigstore/TUF. The
//!   groups are read from the provider that is actually installed
//!   ([`rustls::crypto::CryptoProvider::get_default`]), whoever installed it.
//! * **native-tls**: OpenSSL on Linux (SChannel on Windows,
//!   Security.framework on macOS). Outbound HTTP (upstream fetches, sync,
//!   webhooks) in every mode, object storage, OpenSearch, LDAP and SMTP. Which
//!   groups OpenSSL offers depends on the linked library's version and on
//!   `OPENSSL_CONF`, not on anything in this crate, so they are *measured*: a
//!   default `native_tls::TlsConnector`, the one ldap3, lettre and reqwest's
//!   native-tls backend build, sends one ClientHello to a loopback listener,
//!   and the listener reads the `supported_groups` it lists.
//! * **Postgres (sqlx)**: sqlx builds its own rustls config from the ring
//!   provider, ignoring the process default, so it is classical.
//!
//! The report is built at startup ([`warm`]), off the request path, and a
//! complete one is cached for the process lifetime: everything it reflects
//! is read at startup. An incomplete one (a path whose groups could not be
//! determined) is served as is and rebuilt at most once per [`RETRY_AFTER`],
//! by one caller at a time. It opens no connection to anything but its own
//! loopback listener.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rustls::NamedGroup;
use serde::Serialize;
use utoipa::ToSchema;

/// How long the loopback ClientHello capture may take, end to end.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// How long an incomplete report is served before it is rebuilt.
pub(crate) const RETRY_AFTER: Duration = Duration::from_secs(300);

/// The `error` an anonymous `/health` caller sees. The raw error can carry
/// library and platform detail, so it is only served with
/// `EXPOSE_DETAILED_HEALTH` and is logged at warn when it happens.
pub(crate) const REDACTED_ERROR: &str =
    "the key exchange groups could not be determined (details in the server log)";

/// TLS `NamedGroup` codepoints that include ML-KEM: the pure groups
/// MLKEM512/768/1024 (0x0200-0x0202) and the hybrids SecP256r1MLKEM768,
/// X25519MLKEM768 and SecP384r1MLKEM1024 (0x11eb-0x11ed). By codepoint, not
/// by name: rustls 0.23 has no name for 0x11ed.
const PQ_CODEPOINTS: [u16; 6] = [0x0200, 0x0201, 0x0202, 0x11eb, 0x11ec, 0x11ed];

/// Per-path TLS key exchange report, as served under `/health` `crypto`.
#[derive(Clone, Debug, Serialize, ToSchema, PartialEq, Eq)]
pub struct CryptoReport {
    /// The process-default rustls provider (Redis, sigstore/TUF).
    pub rustls: TlsPath,
    /// native-tls: the linked OpenSSL on Linux (outbound HTTP, object
    /// storage, OpenSearch, LDAP, SMTP).
    pub native_tls: TlsPath,
    /// The Postgres connection (sqlx's own rustls config, ring provider).
    pub postgres: TlsPath,
}

impl CryptoReport {
    /// Whether every path's groups were determined.
    fn is_complete(&self) -> bool {
        [&self.rustls, &self.native_tls, &self.postgres]
            .iter()
            .all(|p| p.error.is_none())
    }
}

/// One TLS stack and what it offers.
#[derive(Clone, Debug, Serialize, ToSchema, PartialEq, Eq)]
pub struct TlsPath {
    /// The library or provider: `ring`, `aws-lc-rs`, `OpenSSL`,
    /// `SChannel`, `Security.framework`.
    pub library: String,
    /// The library's version string, when it reports one (OpenSSL). Only
    /// served with `EXPOSE_DETAILED_HEALTH`, because it fingerprints the
    /// build.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The key exchange groups offered, in preference order. `null` when
    /// they could not be determined (see `error`).
    pub kx_groups: Option<Vec<String>>,
    /// Whether a post-quantum (ML-KEM) group is offered. `null` when the
    /// groups could not be determined.
    pub post_quantum: Option<bool>,
    /// The clients that use this path.
    pub used_by: Vec<String>,
    /// Why the groups could not be determined. Generic unless
    /// `EXPOSE_DETAILED_HEALTH` is on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl TlsPath {
    fn from_groups(
        library: &str,
        groups: Result<Vec<NamedGroup>, String>,
        used_by: &[&str],
    ) -> Self {
        let (kx_groups, post_quantum, error) = match groups {
            Ok(g) => (
                Some(g.iter().map(|g| group_name(*g)).collect()),
                Some(g.iter().any(|g| is_post_quantum(*g))),
                None,
            ),
            Err(e) => (None, None, Some(e)),
        };
        Self {
            library: library.to_string(),
            version: None,
            kx_groups,
            post_quantum,
            used_by: used_by.iter().map(|s| s.to_string()).collect(),
            error,
        }
    }
}

/// Whether `group` includes ML-KEM, by its codepoint.
pub(crate) fn is_post_quantum(group: NamedGroup) -> bool {
    PQ_CODEPOINTS.contains(&u16::from(group))
}

/// The display name of a TLS named group, as in the IANA registry:
/// rustls's spelling where it has one (`X25519MLKEM768`, `X25519`,
/// `secp256r1`), the registry name for the hybrids it spells differently or
/// not at all, and `0x....` for anything else.
fn group_name(group: NamedGroup) -> String {
    match u16::from(group) {
        0x11eb => "SecP256r1MLKEM768".to_string(),
        0x11ed => "SecP384r1MLKEM1024".to_string(),
        code => match group {
            NamedGroup::Unknown(_) => format!("0x{code:04x}"),
            known => format!("{known:?}"),
        },
    }
}

/// The groups `provider` offers, in order.
fn provider_groups(provider: &rustls::crypto::CryptoProvider) -> Vec<NamedGroup> {
    provider.kx_groups.iter().map(|g| g.name()).collect()
}

/// `ring` or `aws-lc-rs` for a rustls provider. rustls does not name its
/// providers, but each one's key provider is a distinct unit struct whose
/// `Debug` is its name.
fn provider_library(provider: &rustls::crypto::CryptoProvider) -> String {
    match format!("{:?}", provider.key_provider).as_str() {
        "Ring" => "ring".to_string(),
        "AwsLcRs" => "aws-lc-rs".to_string(),
        other => other.to_string(),
    }
}

/// The rustls process-default path.
fn rustls_path() -> TlsPath {
    let used_by = ["redis", "sigstore/TUF"];
    match rustls::crypto::CryptoProvider::get_default() {
        Some(provider) => TlsPath::from_groups(
            &provider_library(provider),
            Ok(provider_groups(provider)),
            &used_by,
        ),
        None => TlsPath::from_groups(
            "none",
            Err("no process-default rustls provider is installed".to_string()),
            &used_by,
        ),
    }
}

/// The Postgres path: sqlx's own config on the ring provider (sqlx-core's
/// `_tls-rustls-ring-webpki`), which the process default does not reach.
///
/// This reads rustls's own ring default rather than
/// `tls_provider::ring_provider()`, because that is what sqlx-core calls: the
/// pinned group order there does not reach the Postgres connection, and the
/// report should show what Postgres actually offers.
#[allow(deprecated)]
fn postgres_path() -> TlsPath {
    let ring = rustls::crypto::ring::default_provider();
    TlsPath::from_groups("ring", Ok(provider_groups(&ring)), &["postgres (sqlx)"])
}

/// The native-tls library on this platform.
fn native_tls_library() -> &'static str {
    if cfg!(target_os = "windows") {
        "SChannel"
    } else if cfg!(target_vendor = "apple") {
        "Security.framework"
    } else {
        "OpenSSL"
    }
}

/// The linked OpenSSL's version string (`OpenSSL 3.5.0 8 Apr 2025`).
#[cfg(target_os = "linux")]
fn native_tls_version() -> Option<String> {
    Some(openssl::version::version().to_string())
}

#[cfg(not(target_os = "linux"))]
fn native_tls_version() -> Option<String> {
    None
}

/// The native-tls path, with its groups measured from a real ClientHello.
fn native_tls_path() -> TlsPath {
    // reqwest runs on native-tls in every mode: opensearch enables
    // `reqwest/native-tls`, and the rustls provider switch (#6731) does not
    // move it.
    let used_by = [
        "outbound HTTP",
        "object storage",
        "OpenSearch",
        "LDAP",
        "SMTP",
    ];
    let mut path =
        TlsPath::from_groups(native_tls_library(), capture_native_tls_groups(), &used_by);
    path.version = native_tls_version();
    path
}

/// Read one ClientHello from `stream` and return the groups it offers,
/// giving up at `deadline`.
fn read_client_hello_groups(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<Vec<NamedGroup>, String> {
    let mut acceptor = rustls::server::Acceptor::default();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("timed out waiting for the ClientHello".to_string());
        }
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|e| e.to_string())?;
        let read = acceptor.read_tls(stream).map_err(|e| {
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) {
                "timed out waiting for the ClientHello".to_string()
            } else {
                format!("reading the ClientHello failed: {e}")
            }
        })?;
        match acceptor.accept() {
            Ok(Some(accepted)) => {
                return Ok(accepted
                    .client_hello()
                    .named_groups()
                    .unwrap_or_default()
                    .to_vec());
            }
            Ok(None) if read == 0 => {
                return Err("the client closed before sending a ClientHello".to_string())
            }
            Ok(None) => {}
            Err((e, _)) => return Err(format!("the ClientHello did not parse: {e}")),
        }
    }
}

/// Accept the connection whose peer is `expected` (the probe client's own
/// socket). Any other connection to the listener is dropped unread. Gives up
/// when the client thread has finished without one, or at `deadline`.
fn accept_probe_client(
    listener: &TcpListener,
    expected: SocketAddr,
    client: &JoinHandle<Result<(), String>>,
    deadline: Instant,
) -> Result<TcpStream, String> {
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    loop {
        match listener.accept() {
            Ok((stream, peer)) if peer == expected => {
                stream.set_nonblocking(false).map_err(|e| e.to_string())?;
                return Ok(stream);
            }
            Ok(_stranger) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if client.is_finished() {
                    return Err("the TLS client finished without connecting".to_string());
                }
                if Instant::now() >= deadline {
                    return Err("timed out waiting for the TLS client to connect".to_string());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(format!("loopback accept failed: {e}")),
        }
    }
}

/// Start a default native-tls handshake on `stream` and let it fail once
/// the listener hangs up. The handshake result is irrelevant; only the
/// ClientHello it sends matters.
fn send_native_tls_client_hello(stream: TcpStream) -> Result<(), String> {
    let connector =
        native_tls::TlsConnector::new().map_err(|e| format!("native-tls setup failed: {e}"))?;
    stream
        .set_read_timeout(Some(PROBE_TIMEOUT))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(PROBE_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let _ = connector.connect("localhost", stream);
    Ok(())
}

/// Capture the groups a default `native_tls::TlsConnector` offers.
/// Blocking: call off the async runtime.
fn capture_native_tls_groups() -> Result<Vec<NamedGroup>, String> {
    capture_groups_with(send_native_tls_client_hello)
}

/// Bind a loopback listener, connect to it, and run `client` on that
/// connection on another thread; return the groups of its ClientHello.
fn capture_groups_with<F>(client: F) -> Result<Vec<NamedGroup>, String>
where
    F: FnOnce(TcpStream) -> Result<(), String> + Send + 'static,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("loopback bind failed: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let stream = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT)
        .map_err(|e| format!("loopback connect failed: {e}"))?;
    capture_groups_on(listener, stream, client, PROBE_TIMEOUT)
}

/// Run `client` on `client_stream` (a connection to `listener`) and read the
/// ClientHello it sends, accepting only that connection, all within
/// `timeout`.
fn capture_groups_on<F>(
    listener: TcpListener,
    client_stream: TcpStream,
    client: F,
    timeout: Duration,
) -> Result<Vec<NamedGroup>, String>
where
    F: FnOnce(TcpStream) -> Result<(), String> + Send + 'static,
{
    let deadline = Instant::now() + timeout;
    let expected = client_stream.local_addr().map_err(|e| e.to_string())?;
    let handle = std::thread::spawn(move || client(client_stream));
    let groups =
        accept_probe_client(&listener, expected, &handle, deadline).and_then(|mut stream| {
            let groups = read_client_hello_groups(&mut stream, deadline);
            // Close without answering: the client's handshake fails, which
            // is fine.
            let _ = stream.shutdown(std::net::Shutdown::Both);
            groups
        });
    // Closing the listener resets a connection that was never accepted, so
    // the client thread cannot outlive the capture.
    drop(listener);
    let client = handle
        .join()
        .unwrap_or_else(|_| Err("the TLS client thread panicked".to_string()));
    match (groups, client) {
        (Ok(groups), _) => Ok(groups),
        (Err(server), Err(client)) => Err(format!("{server} ({client})")),
        (Err(server), Ok(())) => Err(server),
    }
}

/// Build the report and log, at warn, every path whose groups could not be
/// determined. Blocking (the native-tls capture does a loopback handshake):
/// call off the async runtime.
pub fn build_report() -> CryptoReport {
    let report = CryptoReport {
        rustls: rustls_path(),
        native_tls: native_tls_path(),
        postgres: postgres_path(),
    };
    for (name, path) in [
        ("rustls", &report.rustls),
        ("native_tls", &report.native_tls),
        ("postgres", &report.postgres),
    ] {
        if let Some(error) = &path.error {
            tracing::warn!(
                path = name,
                library = %path.library,
                error = %error,
                "/health crypto: TLS key exchange groups could not be determined"
            );
        }
    }
    report
}

/// The report for a build task that did not return.
fn task_failed(e: tokio::task::JoinError) -> CryptoReport {
    let failed = |library: &str, used_by: &[&str]| {
        TlsPath::from_groups(
            library,
            Err(format!("crypto report task failed: {e}")),
            used_by,
        )
    };
    CryptoReport {
        rustls: failed("unknown", &[]),
        native_tls: failed(native_tls_library(), &[]),
        postgres: postgres_path(),
    }
}

/// A complete report, cached for good; an incomplete one, rebuilt at most
/// once per `retry_after`; and a single-flight guard so concurrent callers
/// never build twice.
pub(crate) struct ReportCache {
    complete: OnceLock<CryptoReport>,
    incomplete: Mutex<Option<(Instant, CryptoReport)>>,
    flight: tokio::sync::Mutex<()>,
    retry_after: Duration,
}

impl ReportCache {
    pub(crate) const fn new(retry_after: Duration) -> Self {
        Self {
            complete: OnceLock::new(),
            incomplete: Mutex::new(None),
            flight: tokio::sync::Mutex::const_new(()),
            retry_after,
        }
    }

    fn cached(&self) -> Option<CryptoReport> {
        if let Some(report) = self.complete.get() {
            return Some(report.clone());
        }
        let incomplete = self
            .incomplete
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        incomplete
            .as_ref()
            .filter(|(at, _)| at.elapsed() < self.retry_after)
            .map(|(_, report)| report.clone())
    }

    /// The cached report, or one built with `build` on the blocking pool.
    pub(crate) async fn get<F>(&self, build: F) -> CryptoReport
    where
        F: FnOnce() -> CryptoReport + Send + 'static,
    {
        if let Some(report) = self.cached() {
            return report;
        }
        let _flight = self.flight.lock().await;
        if let Some(report) = self.cached() {
            return report;
        }
        let report = tokio::task::spawn_blocking(build)
            .await
            .unwrap_or_else(task_failed);
        if report.is_complete() {
            let _ = self.complete.set(report.clone());
        } else {
            *self
                .incomplete
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Some((Instant::now(), report.clone()));
        }
        report
    }
}

static CACHE: ReportCache = ReportCache::new(RETRY_AFTER);

/// Build the process's report in the background, so the first `/health`
/// request finds it cached. Call once at startup, after the rustls provider
/// is installed, from inside the runtime.
pub fn warm() {
    tokio::spawn(async {
        let _ = CACHE.get(build_report).await;
    });
}

/// The process's report. `detailed` keeps library versions and raw errors;
/// otherwise they are removed.
pub async fn report(detailed: bool) -> CryptoReport {
    redact(CACHE.get(build_report).await, detailed)
}

/// Drop version strings and raw errors unless `detailed`.
fn redact(mut report: CryptoReport, detailed: bool) -> CryptoReport {
    if !detailed {
        for path in [
            &mut report.rustls,
            &mut report.native_tls,
            &mut report.postgres,
        ] {
            path.version = None;
            if path.error.is_some() {
                path.error = Some(REDACTED_ERROR.to_string());
            }
        }
    }
    report
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    fn names(groups: &[&str]) -> Vec<String> {
        groups.iter().map(|g| g.to_string()).collect()
    }

    fn ring_groups() -> Vec<NamedGroup> {
        vec![
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ]
    }

    #[test]
    fn post_quantum_is_detected_by_codepoint() {
        for code in [0x0200u16, 0x0201, 0x0202, 0x11eb, 0x11ec, 0x11ed] {
            assert!(is_post_quantum(NamedGroup::from(code)), "0x{code:04x}");
        }
        for code in [
            0x0017u16, 0x0018, 0x001d, 0x001e, 0x0100, 0x01ff, 0x0203, 0x11ea, 0x11ee,
        ] {
            assert!(!is_post_quantum(NamedGroup::from(code)), "0x{code:04x}");
        }
        // 0x11ed has no rustls name: still detected, and named.
        let path = TlsPath::from_groups("x", Ok(vec![NamedGroup::from(0x11ed)]), &[]);
        assert_eq!(path.post_quantum, Some(true));
        assert_eq!(path.kx_groups, Some(names(&["SecP384r1MLKEM1024"])));
    }

    #[test]
    fn group_names_use_the_registry_spelling() {
        assert_eq!(group_name(NamedGroup::X25519MLKEM768), "X25519MLKEM768");
        assert_eq!(group_name(NamedGroup::from(0x11eb)), "SecP256r1MLKEM768");
        assert_eq!(group_name(NamedGroup::X25519), "X25519");
        assert_eq!(group_name(NamedGroup::secp256r1), "secp256r1");
        assert_eq!(group_name(NamedGroup::from(0x1234)), "0x1234");
    }

    #[test]
    fn ring_provider_is_named_and_classical() {
        let ring = crate::tls_provider::ring_provider();
        assert_eq!(provider_library(&ring), "ring");
        assert_eq!(provider_groups(&ring), ring_groups());
    }

    /// Postgres is on sqlx's own ring config: classical, whatever the
    /// process default is.
    #[test]
    fn postgres_is_reported_classical() {
        let pg = postgres_path();
        assert_eq!(pg.library, "ring");
        assert_eq!(pg.post_quantum, Some(false));
        assert_eq!(pg.used_by, names(&["postgres (sqlx)"]));
        assert!(pg.error.is_none());
    }

    /// The rustls path reports the provider that is actually installed.
    /// nextest runs each test in its own process, so installing one here
    /// is private to this test.
    #[test]
    fn rustls_path_reads_the_installed_provider() {
        let _ = crate::tls_provider::ring_provider().install_default();
        let path = rustls_path();
        assert_eq!(path.library, "ring");
        assert_eq!(
            path.kx_groups,
            Some(names(&["X25519", "secp256r1", "secp384r1"]))
        );
        assert_eq!(path.post_quantum, Some(false));
        assert_eq!(path.used_by, names(&["redis", "sigstore/TUF"]));
    }

    /// A probe client that drives a rustls handshake with `provider` until
    /// the listener hangs up.
    fn rustls_client(
        provider: rustls::crypto::CryptoProvider,
    ) -> impl FnOnce(TcpStream) -> Result<(), String> + Send + 'static {
        move |sock| {
            use std::io::Write as _;
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
                .with_safe_default_protocol_versions()
                .map_err(|e| e.to_string())?
                .with_root_certificates(rustls::RootCertStore::empty())
                .with_no_client_auth();
            let conn = rustls::ClientConnection::new(
                Arc::new(config),
                "localhost".try_into().expect("server name"),
            )
            .map_err(|e| e.to_string())?;
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let _ = tls.write_all(b"x");
            Ok(())
        }
    }

    fn reversed_ring() -> rustls::crypto::CryptoProvider {
        let mut provider = crate::tls_provider::ring_provider();
        provider.kx_groups.reverse();
        provider
    }

    /// The loopback capture reads exactly the groups a known client offers,
    /// in order.
    #[test]
    fn capture_reads_the_offered_groups_in_order() {
        let groups = capture_groups_with(rustls_client(reversed_ring())).expect("capture");
        let mut expected = ring_groups();
        expected.reverse();
        assert_eq!(groups, expected);
    }

    /// Only the probe's own connection is read: a stranger that reaches the
    /// listener first, even one sending a valid ClientHello, is dropped.
    #[test]
    fn capture_ignores_a_connection_from_anyone_else() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let stranger = TcpStream::connect(addr).unwrap();
        let mut only_x25519 = crate::tls_provider::ring_provider();
        only_x25519.kx_groups.truncate(1);
        let stranger = std::thread::spawn(move || rustls_client(only_x25519)(stranger));
        // Let the stranger's connection and ClientHello land first.
        std::thread::sleep(Duration::from_millis(50));
        let probe = TcpStream::connect(addr).unwrap();
        let groups = capture_groups_on(
            listener,
            probe,
            rustls_client(reversed_ring()),
            PROBE_TIMEOUT,
        )
        .expect("capture");
        let _ = stranger.join();
        let mut expected = ring_groups();
        expected.reverse();
        assert_eq!(groups, expected, "the stranger's ClientHello was read");
    }

    #[test]
    fn capture_reports_a_client_that_sends_nothing() {
        let err = capture_groups_with(|sock| {
            drop(sock);
            Ok(())
        })
        .expect_err("no ClientHello");
        assert!(err.contains("closed before sending a ClientHello"), "{err}");
    }

    /// A client that holds the connection open without sending anything is
    /// given up on at the overall deadline, not left to block.
    #[test]
    fn capture_gives_up_at_the_deadline() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let probe = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let started = Instant::now();
        let err = capture_groups_on(
            listener,
            probe,
            |sock| {
                std::thread::sleep(Duration::from_millis(600));
                drop(sock);
                Ok(())
            },
            Duration::from_millis(150),
        )
        .expect_err("deadline");
        assert!(
            err.contains("timed out waiting for the ClientHello"),
            "{err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
    }

    /// When the probe's connection never reaches `accept` (here: it is to a
    /// different listener) and the client thread ends, the accept loop stops
    /// at once instead of waiting out the deadline.
    #[test]
    fn capture_stops_when_the_client_finishes_without_connecting() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let elsewhere = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let probe = TcpStream::connect(elsewhere.local_addr().unwrap()).unwrap();
        let started = Instant::now();
        let err = capture_groups_on(
            listener,
            probe,
            |_| Err("client gave up".to_string()),
            Duration::from_secs(30),
        )
        .expect_err("no client");
        assert!(err.contains("finished without connecting"), "{err}");
        assert!(err.contains("client gave up"), "{err}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn capture_reports_a_client_that_sends_garbage() {
        let err = capture_groups_with(|mut sock| {
            use std::io::{Read as _, Write as _};
            let _ = sock.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let mut sink = Vec::new();
            let _ = sock.read_to_end(&mut sink);
            Ok(())
        })
        .expect_err("not TLS");
        assert!(
            err.contains("did not parse") || err.contains("reading the ClientHello failed"),
            "{err}"
        );
    }

    /// The native-tls path offers real groups from the platform library,
    /// and on Linux names the linked OpenSSL.
    #[test]
    fn native_tls_groups_are_measured() {
        let path = native_tls_path();
        let groups = path
            .kx_groups
            .clone()
            .unwrap_or_else(|| panic!("native-tls capture failed: {:?}", path.error));
        assert!(!groups.is_empty());
        assert!(
            groups.iter().any(|g| g == "secp256r1" || g == "X25519"),
            "{groups:?}"
        );
        assert!(path.post_quantum.is_some());
        assert_eq!(path.library, native_tls_library());
        assert_eq!(path.used_by[0], "outbound HTTP");
        if cfg!(target_os = "linux") {
            assert!(
                path.version
                    .as_deref()
                    .is_some_and(|v| v.starts_with("OpenSSL")),
                "{:?}",
                path.version
            );
        }
    }

    fn report_with(native_tls: Result<Vec<NamedGroup>, String>) -> CryptoReport {
        CryptoReport {
            rustls: TlsPath::from_groups("ring", Ok(ring_groups()), &["redis"]),
            native_tls: TlsPath::from_groups("OpenSSL", native_tls, &["LDAP"]),
            postgres: postgres_path(),
        }
    }

    fn counting(
        calls: &Arc<AtomicUsize>,
        native_tls: Result<Vec<NamedGroup>, String>,
        delay: Duration,
    ) -> impl FnOnce() -> CryptoReport + Send + 'static {
        let calls = calls.clone();
        move || {
            calls.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(delay);
            report_with(native_tls)
        }
    }

    #[tokio::test]
    async fn a_complete_report_is_built_once() {
        let cache = ReportCache::new(Duration::from_secs(300));
        let calls = Arc::new(AtomicUsize::new(0));
        let first = cache
            .get(counting(&calls, Ok(ring_groups()), Duration::ZERO))
            .await;
        let second = cache
            .get(counting(&calls, Err("never".into()), Duration::ZERO))
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(first, second);
        assert!(second.native_tls.error.is_none());
    }

    #[tokio::test]
    async fn an_incomplete_report_is_retried_only_after_the_interval() {
        let cache = ReportCache::new(Duration::from_millis(200));
        let calls = Arc::new(AtomicUsize::new(0));
        let failed = cache
            .get(counting(&calls, Err("boom".into()), Duration::ZERO))
            .await;
        assert_eq!(failed.native_tls.error.as_deref(), Some("boom"));
        let again = cache
            .get(counting(&calls, Ok(ring_groups()), Duration::ZERO))
            .await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "retried inside the interval"
        );
        assert_eq!(again, failed, "the failure is served until the retry");

        tokio::time::sleep(Duration::from_millis(250)).await;
        let recovered = cache
            .get(counting(&calls, Ok(ring_groups()), Duration::ZERO))
            .await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert!(recovered.native_tls.error.is_none());
        let cached = cache
            .get(counting(&calls, Err("later".into()), Duration::ZERO))
            .await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "a success is cached for good"
        );
        assert_eq!(cached, recovered);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_callers_build_once() {
        let cache = Arc::new(ReportCache::new(Duration::from_secs(300)));
        let calls = Arc::new(AtomicUsize::new(0));
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let cache = cache.clone();
                let build = counting(
                    &calls,
                    Err("slow failure".into()),
                    Duration::from_millis(100),
                );
                tokio::spawn(async move { cache.get(build).await })
            })
            .collect();
        for task in tasks {
            let report = task.await.expect("task");
            assert_eq!(report.native_tls.error.as_deref(), Some("slow failure"));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1, "single-flight");
    }

    #[test]
    fn redaction_hides_versions_and_raw_errors_unless_detailed() {
        let mut report = report_with(Err("SSL_CTX_new: error:0A000126 in /usr/lib64".into()));
        report.native_tls.version = Some("OpenSSL 3.5.1 1 Jul 2025".into());

        let public = redact(report.clone(), false);
        assert_eq!(public.native_tls.version, None);
        assert_eq!(public.native_tls.error.as_deref(), Some(REDACTED_ERROR));
        assert_eq!(public.rustls.error, None, "no error stays no error");
        assert_eq!(public.native_tls.kx_groups, None);

        let detailed = redact(report.clone(), true);
        assert_eq!(detailed, report);
    }

    #[tokio::test]
    async fn the_process_report_is_complete_and_redacted_unless_detailed() {
        let _ = crate::tls_provider::ring_provider().install_default();
        warm();
        let detailed = report(true).await;
        let public = report(false).await;
        assert!(detailed.is_complete(), "{detailed:?}");
        assert_eq!(public.native_tls.version, None);
        assert_eq!(public.native_tls.kx_groups, detailed.native_tls.kx_groups);
        if cfg!(target_os = "linux") {
            assert!(detailed.native_tls.version.is_some());
        }
    }

    #[test]
    fn serialized_shape_is_additive_and_stable() {
        let path = TlsPath::from_groups("ring", Ok(vec![NamedGroup::X25519]), &["redis"]);
        let json = serde_json::to_value(&path).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "library": "ring",
                "kx_groups": ["X25519"],
                "post_quantum": false,
                "used_by": ["redis"],
            })
        );
        let failed = TlsPath::from_groups("OpenSSL", Err("boom".to_string()), &[]);
        let json = serde_json::to_value(&failed).unwrap();
        assert_eq!(json["kx_groups"], serde_json::Value::Null);
        assert_eq!(json["post_quantum"], serde_json::Value::Null);
        assert_eq!(json["error"], "boom");
    }
}
