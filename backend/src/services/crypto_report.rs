//! The `crypto` block of `/health` (#6733): which TLS key exchange groups
//! each outbound TLS path actually offers, and whether that includes a hybrid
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
//!   webhooks), object storage, OpenSearch, LDAP and SMTP. Which groups
//!   OpenSSL offers depends on the linked library's version and on
//!   `OPENSSL_CONF`, not on anything in this crate, so they are *measured*:
//!   a default `native_tls::TlsConnector`, the one ldap3, lettre and
//!   reqwest's native-tls backend build, sends one ClientHello to a loopback
//!   listener, and the listener reads the `supported_groups` it lists.
//! * **Postgres (sqlx)**: sqlx builds its own rustls config from the ring
//!   provider, ignoring the process default, so it is classical.
//!
//! The report is computed once per process (the configuration it reflects is
//! fixed at startup) and cached. It is read-only and opens no connection to
//! anything but its own loopback listener.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use rustls::NamedGroup;
use serde::Serialize;
use tokio::sync::OnceCell;
use utoipa::ToSchema;

/// How long the loopback ClientHello capture may take, end to end.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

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
    /// Whether a hybrid post-quantum group (an `MLKEM` group) is offered.
    /// `null` when the groups could not be determined.
    pub post_quantum: Option<bool>,
    /// The clients that use this path.
    pub used_by: Vec<String>,
    /// Why the groups could not be determined.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl TlsPath {
    fn from_groups(library: &str, groups: Result<Vec<String>, String>, used_by: &[&str]) -> Self {
        let (kx_groups, error) = match groups {
            Ok(g) => (Some(g), None),
            Err(e) => (None, Some(e)),
        };
        Self {
            library: library.to_string(),
            version: None,
            post_quantum: kx_groups.as_deref().map(offers_post_quantum),
            kx_groups,
            used_by: used_by.iter().map(|s| s.to_string()).collect(),
            error,
        }
    }
}

/// Whether `groups` include an ML-KEM group (hybrid or pure).
pub(crate) fn offers_post_quantum(groups: &[String]) -> bool {
    groups
        .iter()
        .any(|g| g.to_ascii_uppercase().contains("MLKEM"))
}

/// The display name of a TLS named group: rustls's spelling, which matches
/// the IANA registry names (`X25519MLKEM768`, `X25519`, `secp256r1`).
fn group_name(group: NamedGroup) -> String {
    format!("{group:?}")
}

/// The groups `provider` offers, in order.
fn provider_groups(provider: &rustls::crypto::CryptoProvider) -> Vec<String> {
    provider
        .kx_groups
        .iter()
        .map(|g| group_name(g.name()))
        .collect()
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

/// Which stack reqwest-based outbound HTTP runs on. reqwest defaults to
/// native-tls in this build (opensearch enables `reqwest/native-tls`).
fn outbound_http_backend() -> &'static str {
    "native-tls"
}

/// The rustls process-default path.
fn rustls_path() -> TlsPath {
    let mut used_by = vec!["redis", "sigstore/TUF"];
    if outbound_http_backend() == "rustls" {
        used_by.push("outbound HTTP");
    }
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
    let mut used_by = vec!["object storage", "OpenSearch", "LDAP", "SMTP"];
    if outbound_http_backend() == "native-tls" {
        used_by.insert(0, "outbound HTTP");
    }
    let mut path =
        TlsPath::from_groups(native_tls_library(), capture_native_tls_groups(), &used_by);
    path.version = native_tls_version();
    path
}

/// Read one ClientHello from `stream` and return the groups it offers.
fn read_client_hello_groups(stream: &mut TcpStream) -> Result<Vec<String>, String> {
    let mut acceptor = rustls::server::Acceptor::default();
    loop {
        let read = acceptor
            .read_tls(stream)
            .map_err(|e| format!("reading the ClientHello failed: {e}"))?;
        match acceptor.accept() {
            Ok(Some(accepted)) => {
                return Ok(accepted
                    .client_hello()
                    .named_groups()
                    .unwrap_or_default()
                    .iter()
                    .map(|g| group_name(*g))
                    .collect());
            }
            Ok(None) if read == 0 => {
                return Err("the client closed before sending a ClientHello".to_string())
            }
            Ok(None) => {}
            Err((e, _)) => return Err(format!("the ClientHello did not parse: {e}")),
        }
    }
}

/// Accept one connection on `listener` within [`PROBE_TIMEOUT`] and read
/// its ClientHello's groups.
fn capture_one(listener: &TcpListener) -> Result<Vec<String>, String> {
    listener.set_nonblocking(true).map_err(|e| e.to_string())?;
    let deadline = std::time::Instant::now() + PROBE_TIMEOUT;
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if std::time::Instant::now() >= deadline {
                    return Err("no TLS client connected to the loopback listener".to_string());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => return Err(format!("loopback accept failed: {e}")),
        }
    };
    stream.set_nonblocking(false).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(PROBE_TIMEOUT))
        .map_err(|e| e.to_string())?;
    let groups = read_client_hello_groups(&mut stream);
    // Close without answering: the client's handshake fails, which is fine.
    let _ = stream.shutdown(std::net::Shutdown::Both);
    groups
}

/// Start a default native-tls handshake against `addr` and let it fail once
/// the listener hangs up. The handshake result is irrelevant; only the
/// ClientHello it sends matters.
fn send_native_tls_client_hello(addr: SocketAddr) -> Result<(), String> {
    let connector =
        native_tls::TlsConnector::new().map_err(|e| format!("native-tls setup failed: {e}"))?;
    let stream = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT)
        .map_err(|e| format!("loopback connect failed: {e}"))?;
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
fn capture_native_tls_groups() -> Result<Vec<String>, String> {
    capture_groups_with(send_native_tls_client_hello)
}

/// Bind a loopback listener, run `client` against it on another thread, and
/// return the groups of the first ClientHello the listener receives.
fn capture_groups_with<F>(client: F) -> Result<Vec<String>, String>
where
    F: FnOnce(SocketAddr) -> Result<(), String> + Send + 'static,
{
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .map_err(|e| format!("loopback bind failed: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    let client = std::thread::spawn(move || client(addr));
    let groups = capture_one(&listener);
    let client = client
        .join()
        .unwrap_or_else(|_| Err("the TLS client thread panicked".to_string()));
    match (groups, client) {
        (Ok(groups), _) => Ok(groups),
        (Err(_), Err(client)) => Err(client),
        (Err(server), Ok(())) => Err(server),
    }
}

/// Build the report. Blocking (the native-tls capture does a loopback
/// handshake): call off the async runtime.
pub fn build_report() -> CryptoReport {
    CryptoReport {
        rustls: rustls_path(),
        native_tls: native_tls_path(),
        postgres: postgres_path(),
    }
}

/// The process's report, built on first use and cached for the process
/// lifetime. `detailed` keeps library versions; otherwise they are removed.
pub async fn report(detailed: bool) -> CryptoReport {
    static REPORT: OnceCell<CryptoReport> = OnceCell::const_new();
    let report = REPORT
        .get_or_init(|| async {
            tokio::task::spawn_blocking(build_report)
                .await
                .unwrap_or_else(|e| {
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
                })
        })
        .await;
    redact(report.clone(), detailed)
}

/// Drop the version strings unless `detailed`.
fn redact(mut report: CryptoReport, detailed: bool) -> CryptoReport {
    if !detailed {
        report.rustls.version = None;
        report.native_tls.version = None;
        report.postgres.version = None;
    }
    report
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn names(groups: &[&str]) -> Vec<String> {
        groups.iter().map(|g| g.to_string()).collect()
    }

    #[test]
    fn post_quantum_means_an_mlkem_group() {
        assert!(offers_post_quantum(&names(&["X25519MLKEM768", "X25519"])));
        assert!(offers_post_quantum(&names(&[
            "secp256r1",
            "SecP256r1MLKEM768"
        ])));
        assert!(offers_post_quantum(&names(&["MLKEM1024"])));
        assert!(!offers_post_quantum(&names(&[
            "X25519",
            "secp256r1",
            "secp384r1"
        ])));
        assert!(!offers_post_quantum(&[]));
    }

    #[test]
    fn group_names_use_the_registry_spelling() {
        assert_eq!(group_name(NamedGroup::X25519MLKEM768), "X25519MLKEM768");
        assert_eq!(group_name(NamedGroup::X25519), "X25519");
        assert_eq!(group_name(NamedGroup::secp256r1), "secp256r1");
    }

    #[test]
    fn ring_provider_is_named_and_classical() {
        let ring = rustls::crypto::ring::default_provider();
        assert_eq!(provider_library(&ring), "ring");
        assert_eq!(
            provider_groups(&ring),
            names(&["X25519", "secp256r1", "secp384r1"])
        );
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
        let _ = rustls::crypto::ring::default_provider().install_default();
        let path = rustls_path();
        assert_eq!(path.library, "ring");
        assert_eq!(
            path.kx_groups,
            Some(names(&["X25519", "secp256r1", "secp384r1"]))
        );
        assert_eq!(path.post_quantum, Some(false));
        assert!(path.used_by.contains(&"redis".to_string()));
    }

    /// Drive a rustls client with `provider` at `addr` until the listener
    /// hangs up.
    fn rustls_client_hello(
        provider: rustls::crypto::CryptoProvider,
    ) -> impl FnOnce(SocketAddr) -> Result<(), String> + Send + 'static {
        move |addr| {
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
            let sock = TcpStream::connect(addr).map_err(|e| e.to_string())?;
            let mut tls = rustls::StreamOwned::new(conn, sock);
            let _ = tls.write_all(b"x");
            Ok(())
        }
    }

    /// The loopback capture reads exactly the groups a known client offers,
    /// in order.
    #[test]
    fn capture_reads_the_offered_groups_in_order() {
        let mut provider = rustls::crypto::ring::default_provider();
        provider.kx_groups.reverse();
        let groups = capture_groups_with(rustls_client_hello(provider)).expect("capture");
        assert_eq!(groups, names(&["secp384r1", "secp256r1", "X25519"]));
    }

    #[test]
    fn capture_reports_a_client_that_sends_nothing() {
        let err = capture_groups_with(|addr| {
            drop(TcpStream::connect(addr).map_err(|e| e.to_string())?);
            Ok(())
        })
        .expect_err("no ClientHello");
        assert!(err.contains("closed before sending a ClientHello"), "{err}");
    }

    #[test]
    fn capture_reports_a_client_that_never_connects() {
        let err =
            capture_groups_with(|_| Err("client gave up".to_string())).expect_err("no client");
        assert_eq!(err, "client gave up");
    }

    #[test]
    fn capture_reports_a_client_that_sends_garbage() {
        let err = capture_groups_with(|addr| {
            use std::io::Write as _;
            let mut sock = TcpStream::connect(addr).map_err(|e| e.to_string())?;
            let _ = sock.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            let _ = sock.shutdown(std::net::Shutdown::Write);
            let mut sink = Vec::new();
            let _ = std::io::Read::read_to_end(&mut sock, &mut sink);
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
        assert_eq!(path.post_quantum, Some(offers_post_quantum(&groups)));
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

    #[tokio::test]
    async fn report_is_cached_and_versions_are_redacted_unless_detailed() {
        let detailed = report(true).await;
        let public = report(false).await;
        assert_eq!(public.native_tls.version, None);
        assert_eq!(public.rustls.version, None);
        assert_eq!(
            public.native_tls.kx_groups, detailed.native_tls.kx_groups,
            "only the version is redacted"
        );
        assert_eq!(report(true).await, detailed, "cached for the process");
        if cfg!(target_os = "linux") {
            assert!(detailed.native_tls.version.is_some());
        }
    }

    #[test]
    fn serialized_shape_is_additive_and_stable() {
        let path = TlsPath::from_groups("ring", Ok(names(&["X25519"])), &["redis"]);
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
