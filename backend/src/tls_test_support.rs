//! Shared TLS test plumbing for the crypto regression harness (#6729).
//!
//! Test code only (declared `#[cfg(test)]` in `lib.rs`) and deliberately not
//! shard-gated, so a test module in any shard can install the provider the
//! way production does and talk to a loopback TLS peer. It holds no tests
//! itself; those are in `crypto_regression_tests`.
//!
//! Three things live here:
//!
//! * [`install_main_provider`], the ONE shared test init. It installs the
//!   process-default rustls provider that `main` installs. Without it a test
//!   process has no process default: a rustls client built with
//!   `ClientConfig::builder()` (Redis) then panics when more than one
//!   provider is compiled in, and a reqwest client on the rustls backend
//!   silently falls back to its own aws-lc-rs provider (reqwest 0.13.5
//!   `async_impl/client.rs:721,2510`). Either way the test would not
//!   exercise what production runs.
//! * Loopback peers ([`spawn_peer`]): a tokio-rustls server on 127.0.0.1
//!   with exactly the key-exchange groups and protocol versions a test asks
//!   for, presenting a leaf issued by a throwaway rcgen CA. It reports what
//!   the client OFFERED (its ClientHello) and what was negotiated, or the
//!   handshake error.
//! * The clients as the backend builds them: [`backend_https_get`] and
//!   [`backend_redis_ping`].
//!
//! Note on reqwest (#6729): the backend's reqwest clients do NOT use rustls.
//! `opensearch`'s default `native-tls` feature turns on reqwest's, and
//! reqwest 0.13.5 then defaults every `ClientBuilder` to native-tls
//! (`tls.rs:621-635`): OpenSSL on Linux, Schannel on Windows,
//! Security.framework on macOS. The installed rustls provider therefore
//! governs Redis and the rustls-only clients, not the upstream, webhook, SSO
//! or replication clients, in every `AK_TLS_PROVIDER` mode (#6731); PQ on
//! the OpenSSL path is #6752. [`ReqwestTls::Rustls`] is the control that
//! shows what rustls would offer.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{CipherSuite, NamedGroup, ProtocolVersion, SupportedProtocolVersion};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::oneshot;

/// How long a test waits for a loopback handshake or request.
pub(crate) const LOOPBACK_TIMEOUT: Duration = Duration::from_secs(15);

/// The key-exchange groups the default provider offers, in order: aws-lc-rs
/// with the X25519MLKEM768 hybrid first (#6731, `tls_provider::select`).
pub(crate) const DEFAULT_KX_GROUPS: &[NamedGroup] = &[
    NamedGroup::X25519MLKEM768,
    NamedGroup::secp384r1,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
];

/// Install the process-default rustls provider exactly as the backend's
/// entry points do with no TLS settings: every binary calls
/// `tls_provider::install_process_provider`, which with `AK_TLS_PROVIDER` and
/// `AK_TLS_PQ` unset installs aws-lc-rs with the X25519MLKEM768 hybrid first
/// (#6731, [`DEFAULT_KX_GROUPS`]). This calls the
/// same `install(select(..))` with both unset, so it does not depend on the
/// test process's environment.
/// `crypto_regression_tests::provider::install_default_sites_are_the_ones_the_harness_mirrors`
/// fails if the install path changes without this function changing with it.
///
/// Idempotent: a second call keeps the first install. Returns the provider
/// that is now the process default, which is what every rustls client built
/// with `ClientConfig::builder()` (Redis) or `get_default()` (reqwest on its
/// rustls backend) uses.
pub(crate) fn install_main_provider() -> Arc<CryptoProvider> {
    crate::tls_provider::install(crate::tls_provider::select(None, None))
        .expect("install the default TLS crypto provider");
    CryptoProvider::get_default()
        .expect("a process-default rustls provider after install")
        .clone()
}

/// The key-exchange groups `provider` offers, in preference order.
pub(crate) fn kx_group_names(provider: &CryptoProvider) -> Vec<NamedGroup> {
    provider.kx_groups.iter().map(|g| g.name()).collect()
}

/// Which crypto backend a provider came from: rustls's ring provider debugs
/// its primitives as `Ring`, the aws-lc-rs one as `AwsLcRs`.
pub(crate) fn provider_backend(provider: &CryptoProvider) -> String {
    format!("{:?}", provider.secure_random)
}

/// The crypto backend of a loopback peer.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PeerBackend {
    Ring,
    AwsLcRs,
}

/// What a loopback peer offers.
#[derive(Clone, Debug)]
pub(crate) struct PeerSpec {
    backend: PeerBackend,
    /// `None`: the backend's default groups.
    groups: Option<Vec<NamedGroup>>,
    versions: &'static [&'static SupportedProtocolVersion],
}

static TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
static TLS12_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
static ALL_VERSIONS: &[&SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

impl PeerSpec {
    fn only(backend: PeerBackend, group: NamedGroup) -> Self {
        Self {
            backend,
            groups: Some(vec![group]),
            versions: ALL_VERSIONS,
        }
    }

    /// A post-quantum server that accepts nothing but the X25519MLKEM768
    /// hybrid (TLS 1.3 only, the hybrid does not exist in TLS 1.2).
    pub(crate) fn hybrid_only() -> Self {
        Self {
            backend: PeerBackend::AwsLcRs,
            groups: Some(vec![NamedGroup::X25519MLKEM768]),
            versions: TLS13_ONLY,
        }
    }

    pub(crate) fn x25519_only() -> Self {
        Self::only(PeerBackend::Ring, NamedGroup::X25519)
    }

    pub(crate) fn p256_only() -> Self {
        Self::only(PeerBackend::Ring, NamedGroup::secp256r1)
    }

    pub(crate) fn p384_only() -> Self {
        Self::only(PeerBackend::Ring, NamedGroup::secp384r1)
    }

    /// A classical server with ring's groups (X25519, P-256, P-384) and no
    /// ML-KEM, TLS 1.2 and 1.3: what most Redis and Postgres servers look like.
    pub(crate) fn classical() -> Self {
        Self {
            backend: PeerBackend::Ring,
            groups: None,
            versions: ALL_VERSIONS,
        }
    }

    /// A classical server that speaks TLS 1.2 and nothing newer.
    pub(crate) fn tls12_only() -> Self {
        Self {
            backend: PeerBackend::Ring,
            groups: None,
            versions: TLS12_ONLY,
        }
    }

    /// A server that offers the hybrid AND the classical groups (aws-lc-rs
    /// defaults), the shape of a current PQC-capable public endpoint: what
    /// gets negotiated depends only on what the client offers first.
    pub(crate) fn pq_capable() -> Self {
        Self {
            backend: PeerBackend::AwsLcRs,
            groups: Some(vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]),
            versions: ALL_VERSIONS,
        }
    }

    fn provider(&self) -> CryptoProvider {
        let (mut provider, all): (CryptoProvider, &[&'static dyn SupportedKxGroup]) =
            match self.backend {
                PeerBackend::Ring => (
                    rustls::crypto::ring::default_provider(),
                    rustls::crypto::ring::ALL_KX_GROUPS,
                ),
                PeerBackend::AwsLcRs => (
                    rustls::crypto::aws_lc_rs::default_provider(),
                    rustls::crypto::aws_lc_rs::ALL_KX_GROUPS,
                ),
            };
        if let Some(wanted) = &self.groups {
            provider.kx_groups = wanted
                .iter()
                .map(|name| {
                    *all.iter()
                        .find(|g| g.name() == *name)
                        .unwrap_or_else(|| panic!("{:?} has no {name:?}", self.backend))
                })
                .collect();
        }
        provider
    }
}

/// A throwaway CA and a leaf for `localhost` / 127.0.0.1 issued by it.
pub(crate) struct TestPki {
    /// The CA certificate, PEM: what a client must trust.
    pub(crate) ca_pem: String,
    leaf: CertificateDer<'static>,
    leaf_key: Vec<u8>,
}

/// Mint a fresh [`TestPki`].
pub(crate) fn test_pki() -> TestPki {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).expect("CA params");
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "artifact-keeper crypto harness CA",
    );
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = rcgen::KeyPair::generate().expect("CA key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let mut params =
        rcgen::CertificateParams::new(vec!["localhost".to_string()]).expect("leaf params");
    params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate().expect("leaf key");
    let leaf = params.signed_by(&key, &issuer).expect("sign leaf");
    TestPki {
        ca_pem: ca_cert.pem(),
        leaf: leaf.der().clone(),
        leaf_key: key.serialize_der(),
    }
}

/// What a loopback peer saw on its first TLS connection.
#[derive(Clone, Debug)]
pub(crate) struct HandshakeOutcome {
    /// The client's `supported_groups`, in its preference order.
    pub(crate) offered_groups: Vec<NamedGroup>,
    /// The client's cipher suites, in its preference order.
    pub(crate) offered_suites: Vec<CipherSuite>,
    /// The negotiated parameters, or the server-side handshake error.
    pub(crate) result: Result<Negotiated, String>,
}

impl HandshakeOutcome {
    /// Whether the client offered the X25519MLKEM768 hybrid.
    pub(crate) fn offered_hybrid(&self) -> bool {
        self.offered_groups.contains(&NamedGroup::X25519MLKEM768)
    }
}

/// The parameters a completed handshake settled on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Negotiated {
    pub(crate) group: Option<NamedGroup>,
    pub(crate) version: Option<ProtocolVersion>,
}

/// The application protocol a loopback peer speaks after the handshake.
#[derive(Clone, Copy, Debug)]
pub(crate) enum PeerApp {
    /// Answers one HTTP/1.1 request with `200 ok`.
    Http,
    /// Answers RESP commands: `PING` with `+PONG`, anything else `+OK`.
    Resp,
}

/// A running loopback TLS server. Dropping it stops the accept loop.
pub(crate) struct LoopbackPeer {
    pub(crate) addr: SocketAddr,
    pub(crate) ca_pem: String,
    outcome: Option<oneshot::Receiver<HandshakeOutcome>>,
    task: tokio::task::JoinHandle<()>,
}

impl LoopbackPeer {
    /// The first connection's handshake result. Panics if no client
    /// connected within [`LOOPBACK_TIMEOUT`].
    pub(crate) async fn outcome(&mut self) -> HandshakeOutcome {
        let rx = self.outcome.take().expect("outcome() is called once");
        tokio::time::timeout(LOOPBACK_TIMEOUT, rx)
            .await
            .expect("no TLS client reached the loopback peer")
            .expect("loopback peer stopped before reporting")
    }
}

impl Drop for LoopbackPeer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Start a loopback TLS server for `spec`, speaking `app`.
pub(crate) async fn spawn_peer(spec: PeerSpec, app: PeerApp) -> LoopbackPeer {
    let pki = test_pki();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(spec.provider()))
        .with_protocol_versions(spec.versions)
        .expect("peer protocol versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![pki.leaf.clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.leaf_key.clone())),
        )
        .expect("peer certificate");
    let mut config = config;
    config.alpn_protocols = match app {
        PeerApp::Http => vec![b"http/1.1".to_vec()],
        PeerApp::Resp => Vec::new(),
    };
    let config = Arc::new(config);
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind loopback peer");
    let addr = listener.local_addr().expect("peer address");
    let (tx, rx) = oneshot::channel();
    let report = Arc::new(Mutex::new(Some(tx)));
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let config = config.clone();
            let report = report.clone();
            tokio::spawn(async move {
                let first = |outcome: HandshakeOutcome| {
                    if let Some(tx) = report.lock().unwrap_or_else(|p| p.into_inner()).take() {
                        let _ = tx.send(outcome);
                    }
                };
                let lazy =
                    tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp);
                let start = match lazy.await {
                    Ok(start) => start,
                    Err(e) => {
                        return first(HandshakeOutcome {
                            offered_groups: Vec::new(),
                            offered_suites: Vec::new(),
                            result: Err(e.to_string()),
                        })
                    }
                };
                let hello = start.client_hello();
                let offered_groups = hello.named_groups().map(<[_]>::to_vec).unwrap_or_default();
                let offered_suites = hello.cipher_suites().to_vec();
                match start.into_stream(config).await {
                    Err(e) => first(HandshakeOutcome {
                        offered_groups,
                        offered_suites,
                        result: Err(e.to_string()),
                    }),
                    Ok(tls) => {
                        let conn = tls.get_ref().1;
                        first(HandshakeOutcome {
                            offered_groups,
                            offered_suites,
                            result: Ok(Negotiated {
                                group: conn.negotiated_key_exchange_group().map(|g| g.name()),
                                version: conn.protocol_version(),
                            }),
                        });
                        let _ = serve(tls, app).await;
                    }
                }
            });
        }
    });
    LoopbackPeer {
        addr,
        ca_pem: pki.ca_pem,
        outcome: Some(rx),
        task,
    }
}

async fn serve<S>(stream: S, app: PeerApp) -> std::io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let (read, mut write) = tokio::io::split(stream);
    let mut read = BufReader::new(read);
    match app {
        PeerApp::Http => {
            let mut line = String::new();
            loop {
                line.clear();
                if read.read_line(&mut line).await? == 0 || line == "\r\n" {
                    break;
                }
            }
            write
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok")
                .await?;
            write.shutdown().await
        }
        PeerApp::Resp => {
            while let Some(command) = read_resp_command(&mut read).await? {
                let reply: &[u8] = if command
                    .first()
                    .is_some_and(|c| c.eq_ignore_ascii_case("PING"))
                {
                    b"+PONG\r\n"
                } else {
                    b"+OK\r\n"
                };
                write.write_all(reply).await?;
                write.flush().await?;
            }
            Ok(())
        }
    }
}

/// One RESP array-of-bulk-strings command, or `None` at end of stream.
async fn read_resp_command<R>(read: &mut R) -> std::io::Result<Option<Vec<String>>>
where
    R: tokio::io::AsyncBufRead + Unpin,
{
    fn header(line: &str, marker: char) -> std::io::Result<usize> {
        line.trim_end()
            .strip_prefix(marker)
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| std::io::Error::other(format!("bad RESP header {line:?}")))
    }
    let mut line = String::new();
    if read.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    let count = header(&line, '*')?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        line.clear();
        read.read_line(&mut line).await?;
        let len = header(&line, '$')?;
        let mut buf = vec![0u8; len + 2];
        read.read_exact(&mut buf).await?;
        buf.truncate(len);
        args.push(String::from_utf8_lossy(&buf).into_owned());
    }
    Ok(Some(args))
}

/// Which TLS stack a harness reqwest client uses.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ReqwestTls {
    /// Whatever `plain_client_builder` selects, exactly as the backend
    /// builds its clients (native-tls on main, see the module docs).
    AsBuilt,
    /// The same builder forced onto rustls, which takes the process-default
    /// provider (or reqwest's aws-lc-rs fallback when none is installed).
    Rustls,
}

/// The reqwest client the backend builds for an outbound TLS call, aimed at
/// `peer`.
///
/// Every outbound builder in `services::http_client` starts from
/// [`crate::services::http_client::plain_client_builder`], and the TLS
/// configuration reqwest derives from a builder depends only on its TLS
/// backend, the provider (rustls only), the protocol versions (the backend
/// sets none) and the roots. The production builders add the SSRF resolver,
/// redirect policy and codec settings on top, and trust a private CA through
/// `add_root_certificate` (`apply_custom_ca_cert`, `CUSTOM_CA_CERT_PATH`).
/// This adds the CA the same way. The SSRF resolver is left out because it
/// refuses loopback by design, and `no_proxy()` keeps a proxy variable in
/// the environment from capturing the request.
pub(crate) fn backend_reqwest_client(peer: &LoopbackPeer, tls: ReqwestTls) -> reqwest::Client {
    let builder = crate::services::http_client::plain_client_builder();
    let builder = match tls {
        ReqwestTls::AsBuilt => builder,
        ReqwestTls::Rustls => builder.tls_backend_rustls(),
    };
    builder
        .add_root_certificate(
            reqwest::Certificate::from_pem(peer.ca_pem.as_bytes()).expect("CA PEM"),
        )
        .resolve("localhost", peer.addr)
        .no_proxy()
        .connect_timeout(LOOPBACK_TIMEOUT)
        .timeout(LOOPBACK_TIMEOUT)
        .build()
        .expect("build backend reqwest client")
}

/// GET `https://localhost:<port>/` on `peer` with [`backend_reqwest_client`].
pub(crate) async fn backend_https_get(
    peer: &LoopbackPeer,
    tls: ReqwestTls,
) -> reqwest::Result<String> {
    let url = format!("https://localhost:{}/", peer.addr.port());
    backend_reqwest_client(peer, tls)
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await
}

/// `PING` over `rediss://` to `peer`, through the Redis client the way
/// `RedisPackumentCache` builds it (`redis::Client`, then a
/// `ConnectionManager` with one retry and bounded timeouts). The rustls
/// config comes from the same `ClientConfig::builder()` call as
/// `Client::open` (redis 1.8.3 `connection.rs:1227`), so it uses the
/// process-default provider; only the root store differs: the peer's CA
/// instead of the platform store.
pub(crate) async fn backend_redis_ping(peer: &LoopbackPeer) -> redis::RedisResult<String> {
    let client = redis::Client::build_with_tls(
        format!("rediss://127.0.0.1:{}/", peer.addr.port()),
        redis::TlsCertificates {
            client_tls: None,
            root_cert: Some(peer.ca_pem.clone().into_bytes()),
        },
    )?;
    let config = redis::aio::ConnectionManagerConfig::new()
        .set_connection_timeout(Some(LOOPBACK_TIMEOUT))
        .set_response_timeout(Some(LOOPBACK_TIMEOUT))
        .set_number_of_retries(1);
    let mut manager = client.get_connection_manager_with_config(config).await?;
    redis::cmd("PING").query_async(&mut manager).await
}
