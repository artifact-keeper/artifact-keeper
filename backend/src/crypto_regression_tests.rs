//! Crypto regression harness (#6729, step A1 of the FIPS/PQC rollout, epic
//! #6728). Test code only; it changes no product behaviour.
//!
//! Every later crypto change (B: PBKDF2 verifier, C: aws-lc-rs with hybrid
//! post-quantum key exchange as the default provider, D: the FIPS build) is
//! measured against these tests. Since C (#6731) the default rustls provider
//! is aws-lc-rs with the X25519MLKEM768 hybrid first; `AK_TLS_PQ=off` and
//! `AK_TLS_PROVIDER=ring` are the rollbacks (`rollbacks` below):
//!
//! * `provider`: the provider the entry points install, its exact
//!   key-exchange group list, and that the shared test init
//!   ([`crate::tls_test_support::install_main_provider`]) installs the same
//!   thing.
//! * `loopback`: real TLS handshakes from the reqwest and Redis clients, as
//!   the backend builds them, to local tokio-rustls peers that offer only one
//!   kind of key exchange, recording what each client offered.
//! * `golden`: data written by v1.12.4 (`backend/test_fixtures/
//!   crypto-golden-1.12.4/`) still reads. The fixtures that only a private
//!   read path can check are read next to that path: TOTP seeds and backup
//!   codes in `api/handlers/totp.rs`, plugin signatures in
//!   `services/wasm_plugin_service.rs`.
//!
//! The dependency-graph half of the harness is
//! `scripts/ci/crypto-provider-graph.py` (Check Rust).

/// The provider the backend installs and what it offers.
mod provider {
    use crate::tls_test_support::{
        install_main_provider, kx_group_names, provider_backend, DEFAULT_KX_GROUPS,
    };
    use rustls::crypto::CryptoProvider;
    use rustls::NamedGroup;

    fn suite_names(provider: &CryptoProvider) -> Vec<String> {
        provider
            .cipher_suites
            .iter()
            .map(|s| format!("{:?}", s.suite()))
            .collect()
    }

    /// The 1.13.0 default (#6728, #6731): aws-lc-rs, hybrid first.
    #[test]
    fn shared_init_installs_the_default_aws_lc_rs_with_its_exact_group_list() {
        let installed = install_main_provider();
        assert_eq!(provider_backend(&installed), "AwsLcRs");
        assert_eq!(kx_group_names(&installed), DEFAULT_KX_GROUPS);
        assert_eq!(
            kx_group_names(&installed),
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::secp384r1,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
            ]
        );
        // Apart from the explicit group list, aws-lc-rs's default provider.
        assert_eq!(
            suite_names(&installed),
            suite_names(&rustls::crypto::aws_lc_rs::default_provider())
        );
        assert_eq!(
            suite_names(&installed),
            [
                "TLS13_AES_256_GCM_SHA384",
                "TLS13_AES_128_GCM_SHA256",
                "TLS13_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            ]
        );
    }

    #[test]
    fn shared_init_is_idempotent() {
        let first = install_main_provider();
        let second = install_main_provider();
        assert!(std::sync::Arc::ptr_eq(&first, &second));
    }

    /// What reqwest's rustls backend falls back to when nothing is installed,
    /// and what sqlx's own provider would offer if it ever picked aws-lc-rs:
    /// the aws-lc-rs default list. Its ORDER depends on rustls's `prefer-post-quantum`
    /// feature, which is on today only through a transitive dependency
    /// (recorded in scripts/ci/crypto-provider-graph.baseline).
    #[test]
    fn aws_lc_rs_default_list_in_this_build_puts_the_hybrid_first() {
        let aws = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(provider_backend(&aws), "AwsLcRs");
        assert_eq!(
            kx_group_names(&aws),
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp256r1,
                NamedGroup::secp384r1,
            ]
        );
    }

    /// Whole files that are test code: test modules split into their own
    /// file and this harness's helpers.
    fn is_test_only_file(rel: &str) -> bool {
        let name = rel.rsplit('/').next().unwrap_or(rel);
        rel.contains("/tests/")
            || name == "tests.rs"
            || name.ends_with("_tests.rs")
            || name.starts_with("test_")
            || name == "tls_test_support.rs"
    }

    /// Every production `.install_default()` call, by file. Since #6731 there
    /// is exactly one, inside `tls_provider::install`, and every entry point
    /// reaches it through `install_process_provider` (see
    /// `every_entry_point_installs_through_the_one_selector`).
    /// [`install_main_provider`] calls the same `install`; add a second
    /// install site and this fails until the harness accounts for it.
    #[test]
    fn install_default_sites_are_the_ones_the_harness_mirrors() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut sites = Vec::new();
        let mut stack = vec![src.clone()];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).expect("read src dir") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                let rel = path
                    .strip_prefix(&src)
                    .expect("under src")
                    .to_string_lossy()
                    .replace('\\', "/");
                if !rel.ends_with(".rs") || is_test_only_file(&rel) {
                    continue;
                }
                let text = std::fs::read_to_string(&path).expect("read source");
                let production = text.split("\n#[cfg(test)]").next().unwrap_or_default();
                for _ in production.matches(".install_default()") {
                    sites.push(rel.clone());
                }
            }
        }
        assert_eq!(
            sites,
            ["tls_provider.rs"],
            "a process-default provider is installed outside tls_provider::install; \
             route it through tls_provider::install_process_provider (#6731)"
        );
    }

    /// Every `[[bin]]` target, so a new binary cannot be added without
    /// deciding how it gets its TLS provider.
    #[test]
    fn binary_targets_are_the_known_two() {
        assert_eq!(
            bin_sources(),
            ["src/main.rs", "src/bin/mcp_introspector/main.rs"]
        );
    }

    fn bin_sources() -> Vec<String> {
        let manifest = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"),
        )
        .expect("read Cargo.toml");
        manifest
            .split("[[bin]]")
            .skip(1)
            .filter_map(|block| {
                block
                    .lines()
                    .find_map(|l| l.trim().strip_prefix("path = "))
                    .map(|p| p.trim_matches('"').to_string())
            })
            .collect()
    }

    /// Each binary, and the `db-migrate` subcommand of the server binary,
    /// installs through `install_process_provider` in its production code,
    /// so all of them honour AK_TLS_PROVIDER / AK_TLS_PQ the same way (#6731).
    #[test]
    fn every_entry_point_installs_through_the_one_selector() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut entry_points = bin_sources();
        entry_points.push("src/cli/db_migrate.rs".to_string());
        for rel in entry_points {
            let text = std::fs::read_to_string(root.join(&rel)).expect("read entry point");
            let production = text.split("\n#[cfg(test)]").next().unwrap_or_default();
            assert!(
                production.contains("tls_provider::install_process_provider()"),
                "{rel} does not install the TLS provider through \
                 tls_provider::install_process_provider"
            );
        }
    }
}

/// Handshakes from the backend's clients to single-purpose loopback peers.
///
/// With the default settings (#6729, #6731):
///
/// * Redis (`rediss://`) is on rustls with the installed default provider
///   (aws-lc-rs): it offers exactly `[X25519MLKEM768, secp384r1, X25519,
///   secp256r1]`, reaches a hybrid-only peer and a PQC-capable peer on the
///   hybrid, still reaches every classical and TLS 1.2-only peer, and
///   settles on P-384 with a classical peer that follows its order (#6806).
/// * The backend's reqwest clients are NOT on rustls: opensearch's default
///   `native-tls` feature makes native-tls reqwest's default backend, so they
///   use the platform stack (OpenSSL on Linux), whatever provider is
///   installed. Their offered groups, and so whether they reach a
///   hybrid-only peer, follow that stack's version: OpenSSL 3.0 (CI, Debian
///   bookworm) offers no hybrid, OpenSSL 3.5 (the vendored openssl-src in
///   the release binaries) does. The tests below assert the rule, not one
///   OpenSSL's list: a hybrid is negotiated if and only if it was offered.
///   C does not change that (PQ on this path is #6752).
/// * `ReqwestTls::Rustls` is the control: the same builder forced onto
///   rustls offers exactly the installed provider's groups.
mod loopback {
    use crate::tls_test_support::{
        backend_https_get, backend_redis_ping, install_main_provider, kx_group_names, spawn_peer,
        HandshakeOutcome, Negotiated, PeerApp, PeerSpec, ReqwestTls, DEFAULT_KX_GROUPS,
    };
    use rustls::{NamedGroup, ProtocolVersion};

    fn tls13(group: NamedGroup) -> Negotiated {
        Negotiated {
            group: Some(group),
            version: Some(ProtocolVersion::TLSv1_3),
        }
    }

    /// One HTTPS GET to a `spec` peer; the server's view of it.
    async fn https(spec: PeerSpec, tls: ReqwestTls) -> (reqwest::Result<String>, HandshakeOutcome) {
        install_main_provider();
        let mut peer = spawn_peer(spec, PeerApp::Http).await;
        let response = backend_https_get(&peer, tls).await;
        (response, peer.outcome().await)
    }

    /// The GET must succeed and negotiate `group` (TLS 1.3).
    async fn https_settles_on(spec: PeerSpec, tls: ReqwestTls, group: NamedGroup) {
        let (response, seen) = https(spec, tls).await;
        assert_eq!(response.expect("HTTPS request"), "ok");
        assert_eq!(seen.result, Ok(tls13(group)), "{seen:?}");
    }

    async fn redis(spec: PeerSpec) -> (redis::RedisResult<String>, HandshakeOutcome) {
        install_main_provider();
        let mut peer = spawn_peer(spec, PeerApp::Resp).await;
        let pong = backend_redis_ping(&peer).await;
        (pong, peer.outcome().await)
    }

    fn assert_no_common_group(seen: &HandshakeOutcome) {
        let err = seen.result.as_ref().expect_err("server must refuse");
        assert!(err.contains("NoKxGroupsInCommon"), "{err}");
    }

    // --- The backend's reqwest clients, as built (native-tls on main) ------

    #[tokio::test]
    async fn backend_reqwest_is_not_on_the_installed_rustls_provider() {
        let (as_built, native) = https(PeerSpec::x25519_only(), ReqwestTls::AsBuilt).await;
        as_built.expect("HTTPS request");
        let (control, rustls) = https(PeerSpec::x25519_only(), ReqwestTls::Rustls).await;
        control.expect("HTTPS request");
        assert_eq!(rustls.offered_groups, DEFAULT_KX_GROUPS);
        assert_ne!(
            (&native.offered_groups, &native.offered_suites),
            (&rustls.offered_groups, &rustls.offered_suites),
            "the backend's reqwest client sent rustls's exact ClientHello lists: it is on \
             rustls now, so the installed provider governs it. Update this harness and \
             the provider rollout notes (#6728)."
        );
    }

    #[tokio::test]
    async fn backend_reqwest_reaches_x25519_only_peer() {
        https_settles_on(
            PeerSpec::x25519_only(),
            ReqwestTls::AsBuilt,
            NamedGroup::X25519,
        )
        .await;
    }

    #[tokio::test]
    async fn backend_reqwest_reaches_p256_only_peer() {
        https_settles_on(
            PeerSpec::p256_only(),
            ReqwestTls::AsBuilt,
            NamedGroup::secp256r1,
        )
        .await;
    }

    #[tokio::test]
    async fn backend_reqwest_reaches_p384_only_peer() {
        https_settles_on(
            PeerSpec::p384_only(),
            ReqwestTls::AsBuilt,
            NamedGroup::secp384r1,
        )
        .await;
    }

    #[tokio::test]
    async fn backend_reqwest_reaches_tls12_only_peer() {
        let (response, seen) = https(PeerSpec::tls12_only(), ReqwestTls::AsBuilt).await;
        assert_eq!(response.expect("HTTPS request"), "ok");
        let negotiated = seen.result.expect("server-side handshake");
        assert_eq!(negotiated.version, Some(ProtocolVersion::TLSv1_2));
        assert!(seen
            .offered_groups
            .contains(&negotiated.group.expect("a group")));
    }

    /// A hybrid is negotiated with a PQC-capable peer exactly when the
    /// platform stack offers it; otherwise X25519.
    #[tokio::test]
    async fn backend_reqwest_with_a_pq_capable_peer_uses_the_hybrid_iff_offered() {
        let (response, seen) = https(PeerSpec::pq_capable(), ReqwestTls::AsBuilt).await;
        assert_eq!(response.expect("HTTPS request"), "ok");
        let expected = if seen.offered_hybrid() {
            NamedGroup::X25519MLKEM768
        } else {
            NamedGroup::X25519
        };
        assert_eq!(seen.result, Ok(tls13(expected)), "{seen:?}");
    }

    #[tokio::test]
    async fn backend_reqwest_reaches_hybrid_only_peer_iff_it_offers_the_hybrid() {
        let (response, seen) = https(PeerSpec::hybrid_only(), ReqwestTls::AsBuilt).await;
        if seen.offered_hybrid() {
            assert_eq!(response.expect("HTTPS request"), "ok");
            assert_eq!(seen.result, Ok(tls13(NamedGroup::X25519MLKEM768)));
        } else {
            response.expect_err("no common group, so the handshake must fail");
            assert_no_common_group(&seen);
        }
    }

    // --- Control: the same builder on rustls with the installed provider ---

    #[tokio::test]
    async fn rustls_reqwest_offers_exactly_the_installed_groups() {
        let installed = install_main_provider();
        let (response, seen) = https(PeerSpec::pq_capable(), ReqwestTls::Rustls).await;
        assert_eq!(response.expect("HTTPS request"), "ok");
        assert_eq!(seen.offered_groups, kx_group_names(&installed));
        assert_eq!(seen.result, Ok(tls13(NamedGroup::X25519MLKEM768)));
    }

    #[tokio::test]
    async fn rustls_reqwest_reaches_hybrid_only_peer_with_the_default() {
        https_settles_on(
            PeerSpec::hybrid_only(),
            ReqwestTls::Rustls,
            NamedGroup::X25519MLKEM768,
        )
        .await;
    }

    /// No process default installed (a fresh nextest process): reqwest's
    /// rustls backend builds its own aws-lc-rs provider, which offers the
    /// hybrid first and so DOES reach the hybrid-only peer. Any switch of
    /// reqwest onto rustls has to install the provider before building a
    /// client, or it runs on this fallback.
    #[tokio::test]
    async fn rustls_reqwest_without_installed_provider_falls_back_to_aws_lc_rs() {
        if rustls::crypto::CryptoProvider::get_default().is_some() {
            // Only reachable under a single-process runner (`cargo test`),
            // where another test installed one first; nextest gives every
            // test its own process.
            eprintln!("skipped: a process-default provider is already installed");
            return;
        }
        let mut peer = spawn_peer(PeerSpec::hybrid_only(), PeerApp::Http).await;
        let response = backend_https_get(&peer, ReqwestTls::Rustls).await;
        assert_eq!(response.expect("HTTPS request"), "ok");
        let seen = peer.outcome().await;
        assert_eq!(
            seen.offered_groups,
            kx_group_names(&rustls::crypto::aws_lc_rs::default_provider())
        );
        assert_eq!(seen.result, Ok(tls13(NamedGroup::X25519MLKEM768)));
    }

    // --- Redis (rediss://): rustls with the installed provider -------------

    #[tokio::test]
    async fn redis_rediss_reaches_classical_peers_offering_exactly_the_installed_groups() {
        for (spec, group) in [
            (PeerSpec::x25519_only(), NamedGroup::X25519),
            (PeerSpec::p256_only(), NamedGroup::secp256r1),
            (PeerSpec::p384_only(), NamedGroup::secp384r1),
        ] {
            let (pong, seen) = redis(spec).await;
            assert_eq!(pong.expect("PING"), "PONG");
            assert_eq!(seen.offered_groups, DEFAULT_KX_GROUPS);
            assert_eq!(seen.result, Ok(tls13(group)), "{seen:?}");
        }
    }

    /// #6806: a peer with X25519, P-256 and P-384 but no ML-KEM, that
    /// follows the client's order, settles on P-384, not X25519.
    #[tokio::test]
    async fn redis_rediss_settles_on_p384_with_a_classical_peer() {
        let (pong, seen) = redis(PeerSpec::classical()).await;
        assert_eq!(pong.expect("PING"), "PONG");
        assert_eq!(seen.offered_groups, DEFAULT_KX_GROUPS);
        assert_eq!(seen.result, Ok(tls13(NamedGroup::secp384r1)), "{seen:?}");
    }

    #[tokio::test]
    async fn redis_rediss_reaches_tls12_only_peer_on_p384() {
        let (pong, seen) = redis(PeerSpec::tls12_only()).await;
        assert_eq!(pong.expect("PING"), "PONG");
        assert_eq!(
            seen.result,
            Ok(Negotiated {
                group: Some(NamedGroup::secp384r1),
                version: Some(ProtocolVersion::TLSv1_2),
            })
        );
    }

    #[tokio::test]
    async fn redis_rediss_negotiates_the_hybrid_with_a_pq_capable_peer() {
        let (pong, seen) = redis(PeerSpec::pq_capable()).await;
        assert_eq!(pong.expect("PING"), "PONG");
        assert_eq!(seen.offered_groups, DEFAULT_KX_GROUPS);
        assert_eq!(seen.result, Ok(tls13(NamedGroup::X25519MLKEM768)));
    }

    #[tokio::test]
    async fn redis_rediss_reaches_hybrid_only_peer_with_the_hybrid() {
        let (pong, seen) = redis(PeerSpec::hybrid_only()).await;
        assert_eq!(pong.expect("PING"), "PONG");
        assert_eq!(seen.result, Ok(tls13(NamedGroup::X25519MLKEM768)));
    }
}

/// The rollbacks (#6731): `AK_TLS_PQ=off` (aws-lc-rs, no ML-KEM group) and
/// `AK_TLS_PROVIDER=ring` (the 1.12 provider). Each test installs the
/// selection the way `install_process_provider` does (one per nextest
/// process) and uses Redis and the rustls control client. The backend's
/// reqwest clients stay on native-tls in every mode.
mod rollbacks {
    use crate::tls_provider::{install, select, PqMode, ProviderKind};
    use crate::tls_test_support::{
        backend_https_get, backend_redis_ping, spawn_peer, HandshakeOutcome, Negotiated, PeerApp,
        PeerSpec, ReqwestTls,
    };
    use rustls::{NamedGroup, ProtocolVersion};

    const CLASSICAL: [NamedGroup; 3] = [
        NamedGroup::secp384r1,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
    ];

    fn roll_back(provider: Option<&str>, pq: Option<&str>, kind: ProviderKind) {
        let selection = install(select(provider, pq)).expect("install the rollback");
        assert_eq!(selection.kind, kind);
        assert_eq!(selection.pq, PqMode::Off);
        assert_eq!(selection.kx_groups, CLASSICAL);
    }

    fn tls13(group: NamedGroup) -> Negotiated {
        Negotiated {
            group: Some(group),
            version: Some(ProtocolVersion::TLSv1_3),
        }
    }

    async fn redis(spec: PeerSpec) -> (redis::RedisResult<String>, HandshakeOutcome) {
        let mut peer = spawn_peer(spec, PeerApp::Resp).await;
        let pong = backend_redis_ping(&peer).await;
        (pong, peer.outcome().await)
    }

    async fn https(spec: PeerSpec, tls: ReqwestTls) -> (reqwest::Result<String>, HandshakeOutcome) {
        let mut peer = spawn_peer(spec, PeerApp::Http).await;
        let response = backend_https_get(&peer, tls).await;
        (response, peer.outcome().await)
    }

    /// Offers exactly the classical list, settles on P-384 with a
    /// PQC-capable peer (#6806), reaches X25519-only and TLS 1.2 peers, and
    /// cannot reach a hybrid-only peer: on Redis and on the rustls control.
    async fn assert_classical_only() {
        for (spec, group) in [
            (PeerSpec::pq_capable(), NamedGroup::secp384r1),
            (PeerSpec::x25519_only(), NamedGroup::X25519),
        ] {
            let (pong, seen) = redis(spec.clone()).await;
            assert_eq!(pong.expect("PING"), "PONG");
            assert_eq!(seen.offered_groups, CLASSICAL);
            assert_eq!(seen.result, Ok(tls13(group)), "{seen:?}");
            let (response, seen) = https(spec, ReqwestTls::Rustls).await;
            assert_eq!(response.expect("HTTPS request"), "ok");
            assert_eq!(seen.offered_groups, CLASSICAL);
            assert_eq!(seen.result, Ok(tls13(group)), "{seen:?}");
        }
        let (pong, seen) = redis(PeerSpec::tls12_only()).await;
        assert_eq!(pong.expect("PING"), "PONG");
        assert_eq!(
            seen.result.expect("TLS 1.2 handshake"),
            Negotiated {
                group: Some(NamedGroup::secp384r1),
                version: Some(ProtocolVersion::TLSv1_2),
            }
        );
        let (pong, seen) = redis(PeerSpec::hybrid_only()).await;
        pong.expect_err("no common group, so the handshake must fail");
        assert_eq!(seen.offered_groups, CLASSICAL);
        let err = seen.result.expect_err("server must refuse");
        assert!(err.contains("NoKxGroupsInCommon"), "{err}");
    }

    #[tokio::test]
    async fn pq_off_offers_no_mlkem_group_on_the_wire() {
        roll_back(None, Some("off"), ProviderKind::AwsLcRs);
        assert_classical_only().await;
    }

    #[tokio::test]
    async fn ring_rollback_is_the_1_12_provider_on_the_wire() {
        roll_back(Some("ring"), None, ProviderKind::Ring);
        assert_classical_only().await;
    }

    /// Neither rollback moves the backend's reqwest clients: they stay on
    /// native-tls, whose ClientHello differs from the rustls control's.
    #[tokio::test]
    async fn backend_reqwest_stays_on_native_tls_under_a_rollback() {
        roll_back(Some("ring"), None, ProviderKind::Ring);
        let (as_built, native) = https(PeerSpec::x25519_only(), ReqwestTls::AsBuilt).await;
        as_built.expect("HTTPS request");
        let (control, rustls) = https(PeerSpec::x25519_only(), ReqwestTls::Rustls).await;
        control.expect("HTTPS request");
        assert_eq!(rustls.offered_groups, CLASSICAL);
        assert_ne!(
            (&native.offered_groups, &native.offered_suites),
            (&rustls.offered_groups, &rustls.offered_suites)
        );
    }
}

/// `AK_TLS_PQ=required` (#6806): aws-lc-rs offering the X25519MLKEM768
/// hybrid and nothing else, so only a post-quantum peer is reached. One
/// install per nextest process, as in `rollbacks`.
mod pq_required {
    use crate::tls_provider::{
        install, required_handshake_hint, select, PqMode, ProviderKind, TlsSelection,
    };
    use crate::tls_test_support::{
        backend_https_get, backend_redis_ping, spawn_peer, HandshakeOutcome, Negotiated, PeerApp,
        PeerSpec, ReqwestTls,
    };
    use rustls::{NamedGroup, ProtocolVersion};

    fn require_pq() -> &'static TlsSelection {
        let selection = install(select(None, Some("required"))).expect("install required");
        assert_eq!(selection.kind, ProviderKind::AwsLcRs);
        assert_eq!(selection.pq, PqMode::Required);
        assert_eq!(selection.kx_groups, [NamedGroup::X25519MLKEM768]);
        selection
    }

    async fn redis(spec: PeerSpec) -> (redis::RedisResult<String>, HandshakeOutcome) {
        let mut peer = spawn_peer(spec, PeerApp::Resp).await;
        let pong = backend_redis_ping(&peer).await;
        (pong, peer.outcome().await)
    }

    async fn https(spec: PeerSpec) -> (reqwest::Result<String>, HandshakeOutcome) {
        let mut peer = spawn_peer(spec, PeerApp::Http).await;
        let response = backend_https_get(&peer, ReqwestTls::Rustls).await;
        (response, peer.outcome().await)
    }

    fn hybrid() -> Negotiated {
        Negotiated {
            group: Some(NamedGroup::X25519MLKEM768),
            version: Some(ProtocolVersion::TLSv1_3),
        }
    }

    #[tokio::test]
    async fn required_reaches_post_quantum_peers_on_the_hybrid() {
        require_pq();
        for spec in [PeerSpec::pq_capable(), PeerSpec::hybrid_only()] {
            let (pong, seen) = redis(spec.clone()).await;
            assert_eq!(pong.expect("PING"), "PONG");
            assert_eq!(seen.offered_groups, [NamedGroup::X25519MLKEM768]);
            assert_eq!(seen.result, Ok(hybrid()), "{seen:?}");
            let (response, seen) = https(spec).await;
            assert_eq!(response.expect("HTTPS request"), "ok");
            assert_eq!(seen.result, Ok(hybrid()), "{seen:?}");
        }
    }

    /// A classical peer, P-384 included, is refused rather than reached on
    /// a classical group, and so is a TLS 1.2-only peer.
    #[tokio::test]
    async fn required_refuses_classical_and_tls12_peers() {
        require_pq();
        for spec in [
            PeerSpec::classical(),
            PeerSpec::p384_only(),
            PeerSpec::x25519_only(),
        ] {
            let (pong, seen) = redis(spec.clone()).await;
            let err = pong.expect_err("no common group, so the handshake must fail");
            // What the cache logs beside the error the Redis client returns.
            let hint = required_handshake_hint(&err.to_string())
                .unwrap_or_else(|| panic!("no hint for {err}"));
            assert!(hint.contains("X25519MLKEM768"), "{hint}");
            assert_eq!(seen.offered_groups, [NamedGroup::X25519MLKEM768]);
            let err = seen.result.expect_err("server must refuse");
            assert!(err.contains("NoKxGroupsInCommon"), "{spec:?}: {err}");
            let (response, _) = https(spec).await;
            response.expect_err("HTTPS must fail too");
        }
        let (pong, seen) = redis(PeerSpec::tls12_only()).await;
        pong.expect_err("TLS 1.2 has no hybrid, so the handshake must fail");
        seen.result.expect_err("server must refuse");
    }
}

/// Data written by v1.12.4 reads on this tree.
mod golden {
    use crate::services::auth_service::AuthService;
    use crate::services::encryption::{decrypt_credentials, CredentialEncryption};
    use crate::services::webhook_signing::{
        compute_legacy_signature, compute_v1_signature, parse_header, render_header,
    };
    use crate::services::webhook_signing_keys::{InstanceSigningKey, Jwk};
    use base64::Engine as _;
    use serde_json::Value;

    const FIXTURES: &str = include_str!("../test_fixtures/crypto-golden-1.12.4/fixtures.json");

    fn fixtures() -> Value {
        serde_json::from_str(FIXTURES).expect("fixtures.json parses")
    }

    fn s<'a>(v: &'a Value, key: &str) -> &'a str {
        v[key]
            .as_str()
            .unwrap_or_else(|| panic!("fixture field {key} missing in {v}"))
    }

    fn b64(v: &Value, key: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(s(v, key))
            .expect("fixture base64")
    }

    fn rows<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
        let rows = v[key].as_array().expect("fixture array");
        assert!(!rows.is_empty(), "fixture family {key} is empty");
        rows
    }

    /// Every family in the file has a reader. A family added to the fixtures
    /// without one fails here instead of being silently unread.
    #[test]
    fn every_fixture_family_has_a_reader() {
        let doc = fixtures();
        let mut families: Vec<&str> = doc
            .as_object()
            .expect("object")
            .keys()
            .map(String::as_str)
            .collect();
        families.sort_unstable();
        assert_eq!(
            families,
            [
                "api_tokens",
                "at_rest",
                "bcrypt_passwords",
                "plugin_signatures", // services/wasm_plugin_service.rs
                "source",
                "totp_backup_codes", // api/handlers/totp.rs
                "totp_seeds",        // api/handlers/totp.rs
                "webhook_signatures",
            ]
        );
        assert_eq!(doc["source"]["tag"], "v1.12.4");
    }

    #[tokio::test]
    async fn bcrypt_password_hashes_from_1_12_4_verify() {
        let doc = fixtures();
        for row in rows(&doc, "bcrypt_passwords") {
            let hash = s(row, "hash");
            assert!(hash.starts_with("$2b$12$"), "{hash}");
            assert!(AuthService::verify_password(s(row, "password"), hash)
                .await
                .expect("verify"));
        }
        let first = &rows(&doc, "bcrypt_passwords")[0];
        assert!(!AuthService::verify_password("wrong", s(first, "hash"))
            .await
            .expect("verify"));
    }

    #[tokio::test]
    async fn api_token_hashes_from_1_12_4_verify() {
        for row in rows(&fixtures(), "api_tokens") {
            let token = s(row, "token");
            assert_eq!(AuthService::api_token_prefix(token), Some(s(row, "prefix")));
            assert!(AuthService::verify_password(token, s(row, "hash"))
                .await
                .expect("verify"));
        }
    }

    #[test]
    fn at_rest_ciphertexts_from_1_12_4_decrypt() {
        let at_rest = &fixtures()["at_rest"];
        // Current HMAC-SHA256 ("HKDF") passphrase derivation.
        for row in rows(at_rest, "hkdf_v1") {
            let plain = decrypt_credentials(&b64(row, "ciphertext_b64"), s(row, "passphrase"))
                .expect("hkdf_v1 decrypts");
            assert_eq!(plain, s(row, "plaintext"));
        }
        // Pre-HKDF raw SHA-256 derivation, read through the same fallback.
        for row in rows(at_rest, "legacy_sha256") {
            let plain = decrypt_credentials(&b64(row, "ciphertext_b64"), s(row, "passphrase"))
                .expect("legacy_sha256 decrypts");
            assert_eq!(plain, s(row, "plaintext"));
        }
        // A raw 32-byte key (AK_WEBHOOK_SECRET_KEY: webhook secrets and the
        // instance Ed25519 signing seed).
        for row in rows(at_rest, "raw_key") {
            let enc = CredentialEncryption::new(&b64(row, "key_b64")).expect("32-byte key");
            assert_eq!(
                enc.decrypt(&b64(row, "ciphertext_b64"))
                    .expect("raw_key decrypts"),
                b64(row, "plaintext_b64")
            );
        }
    }

    /// HMAC is deterministic, so the headers 1.12.4 sent are the ones this
    /// tree sends, and a receiver's check still matches.
    #[test]
    fn webhook_hmac_signatures_from_1_12_4_are_reproduced() {
        for row in rows(&fixtures()["webhook_signatures"], "hmac") {
            let (secret, body) = (s(row, "secret"), s(row, "body").as_bytes());
            let unix = row["unix"].as_i64().expect("unix");
            assert_eq!(compute_v1_signature(secret, unix, body), s(row, "v1_hex"));
            assert_eq!(compute_legacy_signature(secret, body), s(row, "legacy_hex"));
            let header = s(row, "header");
            assert_eq!(
                render_header(unix, body, &[secret, s(row, "old_secret")]),
                header
            );
            let (t, sigs) = parse_header(header).expect("header parses");
            assert_eq!(t, unix);
            assert_eq!(sigs[0], s(row, "v1_hex"));
        }
    }

    /// Ed25519 (RFC 8032) is deterministic: the same seed signs the same
    /// bytes, and the published JWK and kid are unchanged.
    #[test]
    fn webhook_ed25519_signatures_from_1_12_4_verify_and_reproduce() {
        for row in rows(&fixtures()["webhook_signatures"], "ed25519_v2") {
            let seed: [u8; 32] = hex::decode(s(row, "seed_hex"))
                .expect("hex")
                .try_into()
                .expect("32 bytes");
            let key = InstanceSigningKey::from_seed(&seed);
            assert_eq!(key.kid(), s(row, "kid"));
            assert_eq!(key.to_jwk().x, s(row, "jwk_x"));
            let unix = row["unix"].as_i64().expect("unix");
            let id = uuid::Uuid::parse_str(s(row, "webhook_id")).expect("uuid");
            let body = s(row, "body").as_bytes();
            assert_eq!(key.sign_v2(unix, id, body), s(row, "signature_b64url"));
            let jwk = Jwk::from_public_key(&key.public_key_bytes());
            assert!(jwk.verify_v2(unix, id, body, s(row, "signature_b64url")));
            assert!(!jwk.verify_v2(unix + 1, id, body, s(row, "signature_b64url")));
        }
    }
}
