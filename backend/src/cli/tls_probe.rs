//! `artifact-keeper tls-probe [--ca-file PEM] [--print-body] https://HOST[:PORT][/PATH]`:
//! one HTTPS GET through the backend's own outbound HTTP client (#6752).
//!
//! Outbound HTTP (upstream fetches, sync, webhooks, object_store, OpenSearch)
//! goes through reqwest, which runs on native-tls: OpenSSL on Linux, SChannel
//! on Windows, Security.framework on macOS. Which TLS key exchange groups that
//! client offers therefore depends on the OpenSSL the binary is linked with and
//! on that OpenSSL's configuration (the UBI image sets `OPENSSL_CONF`, see
//! docker/Dockerfile.backend), not on anything in this crate. This subcommand
//! lets an operator, and the image smoke in CI (scripts/ci/tls-pq-smoke.sh),
//! check what the shipped binary actually does: point it at a peer that accepts
//! only X25519MLKEM768, and a successful GET means the client offered it.
//!
//! The client is [`plain_client_builder`]'s, plus the probe's own settings,
//! none of which touch TLS: `--ca-file` adds a trust anchor, proxies are off
//! (the handshake under test is the direct one), and the whole request runs
//! under one timeout.
//!
//! Like `healthcheck`, it runs before any config, database or server setup, so
//! it needs no environment beyond the URL.
//!
//! Exit status: 0 when the peer answered with any HTTP status (the handshake
//! succeeded), 1 when the request failed (TLS handshake, connect, timeout), 2
//! on a usage error.
//!
//! [`plain_client_builder`]: crate::services::http_client::plain_client_builder

use std::time::Duration;

/// The argument that selects this subcommand: `artifact-keeper tls-probe`.
pub const SUBCOMMAND: &str = "tls-probe";

/// Budget for the whole request, connect to last body byte.
const TIMEOUT: Duration = Duration::from_secs(15);

/// `--print-body` prints at most this much of the response body.
const MAX_BODY: usize = 64 * 1024;

const USAGE: &str =
    "usage: artifact-keeper tls-probe [--ca-file PEM] [--print-body] https://HOST[:PORT][/PATH]";

/// The parsed command line.
#[derive(Debug, PartialEq, Eq)]
pub struct ProbeArgs {
    pub url: String,
    pub ca_file: Option<String>,
    pub print_body: bool,
}

/// Parse the arguments after `tls-probe`.
pub fn parse_args(args: &[String]) -> Result<ProbeArgs, String> {
    let mut url = None;
    let mut ca_file = None;
    let mut print_body = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Err(USAGE.to_string()),
            "--print-body" => print_body = true,
            "--ca-file" => match it.next() {
                Some(path) => ca_file = Some(path.clone()),
                None => return Err(format!("--ca-file needs a path\n{USAGE}")),
            },
            other if other.starts_with('-') => {
                return Err(format!("unknown option {other:?}\n{USAGE}"))
            }
            other if url.is_none() => url = Some(other.to_string()),
            other => return Err(format!("unexpected argument {other:?}\n{USAGE}")),
        }
    }
    let url = url.ok_or_else(|| USAGE.to_string())?;
    match reqwest::Url::parse(&url) {
        Ok(parsed) if parsed.scheme() == "https" && parsed.host_str().is_some() => {}
        Ok(_) => return Err(format!("{url:?} is not an https:// URL\n{USAGE}")),
        Err(e) => return Err(format!("{url:?} is not a URL: {e}\n{USAGE}")),
    }
    Ok(ProbeArgs {
        url,
        ca_file,
        print_body,
    })
}

/// The outbound client under test: [`plain_client_builder`] plus an optional
/// trust anchor, no proxy and the probe timeout.
///
/// [`plain_client_builder`]: crate::services::http_client::plain_client_builder
pub fn probe_client(ca_pem: Option<&[u8]>) -> Result<reqwest::Client, String> {
    let mut builder = crate::services::http_client::plain_client_builder()
        .no_proxy()
        .timeout(TIMEOUT);
    if let Some(pem) = ca_pem {
        let certs = reqwest::Certificate::from_pem_bundle(pem)
            .map_err(|e| format!("cannot parse the CA file: {e}"))?;
        if certs.is_empty() {
            return Err("the CA file holds no certificate".to_string());
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    builder
        .build()
        .map_err(|e| format!("cannot build the HTTP client: {}", error_chain(&e)))
}

/// What the peer answered.
#[derive(Debug)]
pub struct ProbeOutcome {
    pub status: u16,
    /// The first [`MAX_BODY`] bytes of the body, lossily decoded.
    pub body: String,
}

/// One GET of `url` with `client`. An error carries the whole source chain,
/// which is where native-tls puts the OpenSSL handshake alert.
pub async fn probe(client: &reqwest::Client, url: &str) -> Result<ProbeOutcome, String> {
    let mut response = client.get(url).send().await.map_err(|e| error_chain(&e))?;
    let status = response.status().as_u16();
    let mut body = Vec::new();
    while body.len() < MAX_BODY {
        match response.chunk().await {
            Ok(Some(chunk)) => body.extend_from_slice(&chunk),
            Ok(None) => break,
            // The handshake and the status line already arrived; a body that
            // stops early does not change what the probe is asking.
            Err(_) => break,
        }
    }
    body.truncate(MAX_BODY);
    Ok(ProbeOutcome {
        status,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

/// `e` and every `source()` under it, joined with ": ".
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut source = e.source();
    while let Some(inner) = source {
        out.push_str(": ");
        out.push_str(&inner.to_string());
        source = inner.source();
    }
    out
}

/// Entry point for `artifact-keeper tls-probe ...`; returns the exit status.
pub fn run(args: &[String]) -> i32 {
    let parsed = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(message) => {
            eprintln!("{message}");
            return 2;
        }
    };
    let ca_pem = match parsed.ca_file.as_deref().map(std::fs::read).transpose() {
        Ok(pem) => pem,
        Err(e) => {
            eprintln!("tls-probe: cannot read the CA file: {e}");
            return 2;
        }
    };
    let client = match probe_client(ca_pem.as_deref()) {
        Ok(client) => client,
        Err(message) => {
            eprintln!("tls-probe: {message}");
            return 2;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("tls-probe: cannot start the async runtime: {e}");
            return 1;
        }
    };
    match runtime.block_on(probe(&client, &parsed.url)) {
        Ok(outcome) => {
            println!("tls-probe: {} answered HTTP {}", parsed.url, outcome.status);
            if parsed.print_body {
                println!("{}", outcome.body);
            }
            0
        }
        Err(message) => {
            eprintln!("tls-probe: {} failed: {message}", parsed.url);
            1
        }
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_url_and_options_in_any_order() {
        assert_eq!(
            parse_args(&args(&[
                "--print-body",
                "https://peer:4433/",
                "--ca-file",
                "/ca.pem"
            ]))
            .unwrap(),
            ProbeArgs {
                url: "https://peer:4433/".into(),
                ca_file: Some("/ca.pem".into()),
                print_body: true,
            }
        );
        assert_eq!(
            parse_args(&args(&["https://example.com"])).unwrap(),
            ProbeArgs {
                url: "https://example.com".into(),
                ca_file: None,
                print_body: false,
            }
        );
    }

    #[test]
    fn refuses_bad_command_lines() {
        for bad in [
            &[][..],
            &["--help"][..],
            &["http://peer:4433/"][..],
            &["not a url"][..],
            &["https://a/", "https://b/"][..],
            &["--ca-file"][..],
            &["--insecure", "https://a/"][..],
        ] {
            assert!(parse_args(&args(bad)).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn usage_errors_exit_2_and_unreadable_ca_exits_2() {
        assert_eq!(run(&args(&[])), 2);
        assert_eq!(
            run(&args(&[
                "--ca-file",
                "/nonexistent/ak-tls-probe-ca.pem",
                "https://127.0.0.1:1/"
            ])),
            2
        );
    }

    #[test]
    fn a_ca_file_without_certificates_is_refused() {
        assert!(probe_client(Some(b"not a pem")).is_err());
        assert!(probe_client(None).is_ok());
    }

    #[test]
    fn a_refused_connection_exits_1() {
        // Port 1 on loopback: nothing listens, the connect is refused.
        assert_eq!(run(&args(&["https://127.0.0.1:1/"])), 1);
    }

    /// Handshakes between the real outbound client and local rustls peers that
    /// accept only the groups each test names (#6752). Linux only: there
    /// native-tls is OpenSSL, the backend the shipped images use. The peer
    /// records the group it negotiated, so each test asserts the group and not
    /// only that some handshake happened.
    #[cfg(target_os = "linux")]
    mod handshake {
        use super::super::*;
        use rustls::crypto::aws_lc_rs::kx_group;
        use rustls::crypto::SupportedKxGroup;
        use rustls::NamedGroup;
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        /// Whether the OpenSSL this test binary links offers X25519MLKEM768.
        ///
        /// OpenSSL 3.5 is the first release with ML-KEM, and its default
        /// group list puts X25519MLKEM768 first. A host whose system
        /// configuration overrides the groups (RHEL's DEFAULT crypto policy
        /// does) can force the answer with `AK_TEST_OPENSSL_PQ=0` or `=1`.
        fn linked_openssl_offers_mlkem() -> bool {
            match std::env::var("AK_TEST_OPENSSL_PQ").as_deref() {
                Ok("1") => true,
                Ok("0") => false,
                _ => openssl::version::number() >= 0x3050_0000,
            }
        }

        struct Peer {
            url: String,
            ca_pem: Vec<u8>,
            /// The group the peer negotiated, or the handshake error.
            negotiated: tokio::task::JoinHandle<Result<NamedGroup, String>>,
        }

        /// A one-connection HTTPS peer on loopback that accepts only `groups`.
        async fn peer(groups: Vec<&'static dyn SupportedKxGroup>, tls13_only: bool) -> Peer {
            use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

            let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            // Distinct subject names: rcgen gives every certificate the same
            // default one, and OpenSSL then takes the leaf for self-signed.
            ca_params.distinguished_name.push(
                rcgen::DnType::CommonName,
                "artifact-keeper tls-probe test CA",
            );
            let ca_key = rcgen::KeyPair::generate().unwrap();
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let issuer = rcgen::Issuer::new(ca_params, ca_key);
            let mut leaf_params =
                rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            leaf_params
                .subject_alt_names
                .push(rcgen::SanType::IpAddress(
                    std::net::Ipv4Addr::LOCALHOST.into(),
                ));
            leaf_params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "localhost");
            let leaf_key = rcgen::KeyPair::generate().unwrap();
            let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

            let provider = rustls::crypto::CryptoProvider {
                kx_groups: groups,
                ..rustls::crypto::aws_lc_rs::default_provider()
            };
            let versions: &[&rustls::SupportedProtocolVersion] = if tls13_only {
                &[&rustls::version::TLS13]
            } else {
                rustls::ALL_VERSIONS
            };
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf.der().clone()],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
                )
                .unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let negotiated = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.map_err(|e| e.to_string())?;
                let mut tls = acceptor
                    .accept(tcp)
                    .await
                    .map_err(|e| format!("handshake: {e}"))?;
                let group = tls
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(|g| g.name())
                    .ok_or("no key exchange group")?;
                // Read the request head (bounded), then answer and close.
                let mut head = Vec::new();
                let mut buf = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < 16 * 1024 {
                    let n = tls.read(&mut buf).await.map_err(|e| e.to_string())?;
                    if n == 0 {
                        break;
                    }
                    head.extend_from_slice(&buf[..n]);
                }
                tls.write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok",
                )
                .await
                .map_err(|e| e.to_string())?;
                let _ = tls.shutdown().await;
                Ok(group)
            });
            Peer {
                url: format!("https://localhost:{port}/"),
                ca_pem: ca_cert.pem().into_bytes(),
                negotiated,
            }
        }

        async fn run_probe(
            peer: Peer,
        ) -> (Result<ProbeOutcome, String>, Result<NamedGroup, String>) {
            let client = probe_client(Some(&peer.ca_pem)).expect("client");
            let outcome = probe(&client, &peer.url).await;
            let negotiated = tokio::time::timeout(Duration::from_secs(20), peer.negotiated)
                .await
                .expect("peer task timed out")
                .expect("peer task panicked");
            (outcome, negotiated)
        }

        /// A classical-only peer (X25519, P-256, P-384; TLS 1.2 and 1.3) is
        /// always reached: the classical fallbacks stay in the offer.
        #[tokio::test]
        async fn classical_only_peer_negotiates_a_classical_group() {
            let peer = peer(
                vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
                false,
            )
            .await;
            let (outcome, negotiated) = run_probe(peer).await;
            let outcome = outcome.expect("the outbound client must reach a classical-only peer");
            assert_eq!(outcome.status, 200);
            let group = negotiated.expect("peer handshake");
            assert!(
                [
                    NamedGroup::X25519,
                    NamedGroup::secp256r1,
                    NamedGroup::secp384r1
                ]
                .contains(&group),
                "negotiated {group:?}"
            );
        }

        /// The subcommand end to end: `run` with `--ca-file` reaches a peer
        /// and exits 0. It starts its own runtime, so it runs on a plain
        /// thread outside this test's.
        #[tokio::test]
        async fn the_subcommand_exits_0_when_the_peer_answers() {
            let peer = peer(vec![kx_group::X25519, kx_group::SECP256R1], false).await;
            let dir = tempfile::tempdir().unwrap();
            let ca = dir.path().join("ca.pem");
            std::fs::write(&ca, &peer.ca_pem).unwrap();
            let argv = vec![
                "--ca-file".to_string(),
                ca.to_string_lossy().into_owned(),
                "--print-body".to_string(),
                peer.url.clone(),
            ];
            let probe = std::thread::spawn(move || run(&argv));
            let code = tokio::task::spawn_blocking(move || probe.join().unwrap())
                .await
                .unwrap();
            assert_eq!(code, 0);
            peer.negotiated.await.unwrap().expect("peer handshake");
        }

        /// Each classical fallback on its own: a P-256-only and a P-384-only
        /// peer are reached too.
        #[tokio::test]
        async fn nist_only_peers_are_reached() {
            for (group, name) in [
                (kx_group::SECP256R1, NamedGroup::secp256r1),
                (kx_group::SECP384R1, NamedGroup::secp384r1),
            ] {
                let (outcome, negotiated) = run_probe(peer(vec![group], false).await).await;
                outcome.unwrap_or_else(|e| panic!("{name:?}-only peer: {e}"));
                assert_eq!(negotiated.unwrap(), name);
            }
        }

        /// A hybrid-only peer (X25519MLKEM768, TLS 1.3) is reached exactly
        /// when the linked OpenSSL offers ML-KEM. On an older OpenSSL the
        /// handshake must fail, which is also what shows the peer really
        /// refuses every classical group.
        #[tokio::test]
        async fn hybrid_only_peer_is_reached_iff_openssl_offers_mlkem() {
            let (outcome, negotiated) =
                run_probe(peer(vec![kx_group::X25519MLKEM768], true).await).await;
            if linked_openssl_offers_mlkem() {
                outcome.unwrap_or_else(|e| {
                    panic!(
                        "OpenSSL {} should offer X25519MLKEM768: {e}",
                        openssl::version::version()
                    )
                });
                assert_eq!(negotiated.unwrap(), NamedGroup::X25519MLKEM768);
            } else {
                assert!(
                    outcome.is_err(),
                    "OpenSSL {} reached a hybrid-only peer; set AK_TEST_OPENSSL_PQ=1 if it really offers ML-KEM",
                    openssl::version::version()
                );
                assert!(negotiated.is_err());
            }
        }

        /// A peer that accepts X25519MLKEM768 and X25519 takes whichever the
        /// client sent a key share for, hybrid first. So this checks that the
        /// client sends a hybrid key share (no extra round trip) whenever
        /// OpenSSL offers ML-KEM, and settles for X25519 only when it does not.
        #[tokio::test]
        async fn hybrid_is_preferred_over_x25519_when_offered() {
            let (outcome, negotiated) =
                run_probe(peer(vec![kx_group::X25519MLKEM768, kx_group::X25519], true).await).await;
            outcome.expect("a peer accepting X25519 is always reached");
            let expected = if linked_openssl_offers_mlkem() {
                NamedGroup::X25519MLKEM768
            } else {
                NamedGroup::X25519
            };
            assert_eq!(negotiated.unwrap(), expected);
        }
    }
}
