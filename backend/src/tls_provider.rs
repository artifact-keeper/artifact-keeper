//! The process-wide rustls crypto provider, chosen at startup (#6731).
//!
//! Every binary entry point (`run_server`, the `db-migrate` subcommand and the
//! `ak-mcp-introspector` binary) calls [`install_process_provider`] before it
//! opens a TLS connection. Two environment variables choose what it installs:
//!
//! | Setting | Provider | Key-exchange groups offered, in order |
//! |---|---|---|
//! | neither set (default), or `AK_TLS_PROVIDER=aws-lc-rs` | aws-lc-rs | X25519MLKEM768, secp384r1, X25519, secp256r1 |
//! | `AK_TLS_PQ=off` | aws-lc-rs | secp384r1, X25519, secp256r1 |
//! | `AK_TLS_PQ=required` | aws-lc-rs | X25519MLKEM768 only |
//! | `AK_TLS_PROVIDER=ring` | ring | secp384r1, X25519, secp256r1 |
//!
//! The classical fallback puts P-384 first (#6806): the NSA PQC advisory
//! leaves P-384 and P-521 as the only elliptic curves it keeps. The
//! ClientHello carries one key share, for the first group. rustls would add
//! a free X25519 share next to the hybrid (its classical half, rustls
//! `client/hs.rs`), and a server that takes any share it supports, OpenSSL
//! with a plain group list among them, would settle on X25519 with it.
//! [`HybridAlone`] leaves that share out, so a classical peer that follows
//! the client's order asks for P-384 in a HelloRetryRequest. A server that
//! ranks its own groups still keeps its choice. `required` offers no
//! classical group at all, so a peer without ML-KEM, or on TLS 1.2, fails
//! the handshake.
//!
//! The aws-lc-rs lists are built here, not taken from rustls's defaults: in
//! rustls 0.23.46 `aws_lc_rs::DEFAULT_KX_GROUPS` keeps X25519MLKEM768 in every
//! build (first with the `prefer-post-quantum` feature, last without it,
//! `crypto/aws_lc_rs/mod.rs:254-262`), so only an explicit list can turn the
//! hybrid off. `AK_TLS_PQ=off` therefore offers no ML-KEM group at all.
//!
//! What the choice reaches: rustls clients that take the process default,
//! which today means Redis (`rediss://`).
//! It does NOT reach reqwest: opensearch turns reqwest's `native-tls` feature
//! on, which makes native-tls (OpenSSL on Linux) reqwest's default backend, so
//! upstream, replication, webhook, SSO, object_store and introspector traffic
//! follows the linked OpenSSL (#6752). Postgres stays on ring: sqlx builds its
//! own provider.
//!
//! The variables are the rollback switches: the first response to a TLS
//! problem is `AK_TLS_PQ=off`, then `AK_TLS_PROVIDER=ring`. Neither needs a
//! rebuild.

use std::sync::{Arc, OnceLock};

use rustls::crypto::{ActiveKeyExchange, CryptoProvider, SharedSecret, SupportedKxGroup};
use rustls::{NamedGroup, ProtocolVersion, SupportedProtocolVersion};

/// Chooses the provider: `aws-lc-rs` (default) or `ring` (the rollback).
pub const ENV_PROVIDER: &str = "AK_TLS_PROVIDER";
/// Under `aws-lc-rs`: `on` (default) offers the X25519MLKEM768 hybrid first,
/// `off` offers no ML-KEM group, `required` offers only the hybrid. Ignored
/// under `ring`, with a warning, except `required`, which refuses to start.
/// An unknown value refuses to start under every provider.
pub const ENV_PQ: &str = "AK_TLS_PQ";

/// The crypto backend of the installed provider.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderKind {
    Ring,
    AwsLcRs,
}

impl ProviderKind {
    /// The name in logs, metrics and `AK_TLS_PROVIDER`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ring => "ring",
            Self::AwsLcRs => "aws-lc-rs",
        }
    }
}

/// What [`ENV_PQ`] puts in effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqMode {
    /// No ML-KEM group.
    Off,
    /// The hybrid first, then the classical groups.
    On,
    /// The hybrid only: a peer without it fails the handshake.
    Required,
}

impl PqMode {
    /// The name in logs, metrics and `AK_TLS_PQ`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::Required => "required",
        }
    }
}

/// Something about the settings an operator should hear about once logging
/// is up (installation runs before tracing exists).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectionNote {
    /// `AK_TLS_PROVIDER` held something unknown; ring is used. Logged at error.
    UnknownProvider(String),
    /// `AK_TLS_PQ` held something unknown. [`install`] refuses it: a typo
    /// such as `require` must not fall back to classical groups.
    UnknownPq(String),
    /// `AK_TLS_PQ` was set under ring, which has no hybrid. Logged at warn.
    PqIgnoredUnderRing(String),
    /// `AK_TLS_PQ=required` with a provider other than aws-lc-rs (named
    /// here), which would fall back to ring. [`install`] refuses it.
    PqRequiredUnmet(String),
}

/// The effective setting, as installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsSelection {
    pub kind: ProviderKind,
    /// Whether, and how, the X25519MLKEM768 hybrid is offered.
    pub pq: PqMode,
    /// The groups the provider offers, in order.
    pub kx_groups: Vec<NamedGroup>,
    pub notes: Vec<SelectionNote>,
}

impl TlsSelection {
    /// `X25519MLKEM768,secp384r1,X25519,secp256r1`: the form logs and the
    /// metric label carry.
    pub fn kx_groups_label(&self) -> String {
        self.kx_groups
            .iter()
            .map(|g| format!("{g:?}"))
            .collect::<Vec<_>>()
            .join(",")
    }
}

/// A selection together with the provider that implements it.
pub struct Selected {
    pub selection: TlsSelection,
    pub provider: CryptoProvider,
}

/// `None` for unset or blank.
fn setting(raw: Option<&str>) -> Option<String> {
    raw.map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
}

fn parse_pq(value: &str) -> Option<PqMode> {
    match value {
        "on" | "true" | "1" | "yes" => Some(PqMode::On),
        "off" | "false" | "0" | "no" => Some(PqMode::Off),
        "required" => Some(PqMode::Required),
        _ => None,
    }
}

/// aws-lc-rs's X25519MLKEM768 without the X25519 key share rustls sends
/// beside it, so that share cannot pull a classical peer onto X25519 ahead of
/// P-384 (#6806). Everything else is the wrapped group's.
#[derive(Debug)]
struct HybridAlone;

impl HybridAlone {
    fn inner() -> &'static dyn SupportedKxGroup {
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768
    }
}

impl SupportedKxGroup for HybridAlone {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, rustls::Error> {
        Ok(Box::new(NoComponentShare(Self::inner().start()?)))
    }

    fn start_and_complete(
        &self,
        peer_pub_key: &[u8],
    ) -> Result<rustls::crypto::CompletedKeyExchange, rustls::Error> {
        Self::inner().start_and_complete(peer_pub_key)
    }

    fn name(&self) -> NamedGroup {
        Self::inner().name()
    }

    fn fips(&self) -> bool {
        Self::inner().fips()
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        Self::inner().usable_for_version(version)
    }
}

/// A started hybrid exchange that reports no classical component.
struct NoComponentShare(Box<dyn ActiveKeyExchange>);

impl ActiveKeyExchange for NoComponentShare {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, rustls::Error> {
        self.0.complete(peer_pub_key)
    }

    fn complete_for_tls_version(
        self: Box<Self>,
        peer_pub_key: &[u8],
        tls_version: &SupportedProtocolVersion,
    ) -> Result<SharedSecret, rustls::Error> {
        self.0.complete_for_tls_version(peer_pub_key, tls_version)
    }

    fn pub_key(&self) -> &[u8] {
        self.0.pub_key()
    }

    fn group(&self) -> NamedGroup {
        self.0.group()
    }
}

static HYBRID_ALONE: HybridAlone = HybridAlone;

/// The groups the aws-lc-rs provider offers for `pq`, in order.
fn aws_lc_rs_groups(pq: PqMode) -> Vec<&'static dyn SupportedKxGroup> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let classical = [kx_group::SECP384R1, kx_group::X25519, kx_group::SECP256R1];
    match pq {
        PqMode::Off => classical.to_vec(),
        PqMode::On => std::iter::once(&HYBRID_ALONE as &'static dyn SupportedKxGroup)
            .chain(classical)
            .collect(),
        PqMode::Required => vec![kx_group::X25519MLKEM768],
    }
}

/// ring's groups with P-384 moved to the front, the rest in ring's order.
fn ring_groups() -> Vec<&'static dyn SupportedKxGroup> {
    let mut groups = rustls::crypto::ring::default_provider().kx_groups;
    groups.sort_by_key(|g| g.name() != NamedGroup::secp384r1);
    groups
}

fn ring_selected(notes: Vec<SelectionNote>) -> Selected {
    let mut provider = rustls::crypto::ring::default_provider();
    provider.kx_groups = ring_groups();
    Selected {
        selection: TlsSelection {
            kind: ProviderKind::Ring,
            pq: PqMode::Off,
            kx_groups: provider.kx_groups.iter().map(|g| g.name()).collect(),
            notes,
        },
        provider,
    }
}

/// Choose the provider for the raw values of [`ENV_PROVIDER`] and
/// [`ENV_PQ`]. Pure: reads no environment and installs nothing.
///
/// Values are trimmed and case-insensitive. Unset means aws-lc-rs with the
/// hybrid on. An unknown provider falls back to ring, the conservative
/// choice for a mistyped rollback, and is reported as a note. An unknown
/// `AK_TLS_PQ` is reported as a note that [`install`] refuses, whatever the
/// provider.
pub fn select(provider: Option<&str>, pq: Option<&str>) -> Selected {
    let provider = setting(provider);
    let unknown_provider = provider
        .as_deref()
        .filter(|p| !matches!(*p, "ring" | "aws-lc-rs" | "aws_lc_rs"))
        .map(|p| SelectionNote::UnknownProvider(p.to_string()));
    let pq_raw = setting(pq);
    let pq = match pq_raw.as_deref() {
        None => None,
        Some(v) => match parse_pq(v) {
            Some(mode) => Some(mode),
            None => {
                let notes = unknown_provider
                    .into_iter()
                    .chain([SelectionNote::UnknownPq(v.to_string())])
                    .collect();
                return ring_selected(notes);
            }
        },
    };
    match provider.as_deref() {
        Some("ring") => {
            let notes = match (pq, pq_raw) {
                (Some(PqMode::Required), _) => {
                    vec![SelectionNote::PqRequiredUnmet("ring".to_string())]
                }
                (_, Some(v)) => vec![SelectionNote::PqIgnoredUnderRing(v)],
                (_, None) => Vec::new(),
            };
            ring_selected(notes)
        }
        None | Some("aws-lc-rs" | "aws_lc_rs") => {
            let pq = pq.unwrap_or(PqMode::On);
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = aws_lc_rs_groups(pq);
            Selected {
                selection: TlsSelection {
                    kind: ProviderKind::AwsLcRs,
                    pq,
                    kx_groups: provider.kx_groups.iter().map(|g| g.name()).collect(),
                    notes: Vec::new(),
                },
                provider,
            }
        }
        Some(other) => {
            let mut notes: Vec<SelectionNote> = unknown_provider.into_iter().collect();
            if pq == Some(PqMode::Required) {
                notes.push(SelectionNote::PqRequiredUnmet(other.to_string()));
            }
            ring_selected(notes)
        }
    }
}

static INSTALLED: OnceLock<TlsSelection> = OnceLock::new();

/// The crypto backend a provider's primitives come from: rustls debugs
/// them as `Ring` or `AwsLcRs`. Two providers can offer the same groups
/// (ring, and aws-lc-rs with `AK_TLS_PQ=off`), so the groups alone do not
/// tell them apart.
fn backend_name(provider: &CryptoProvider) -> String {
    format!("{:?}", provider.secure_random)
}

/// Install `selected` as the process-default rustls provider.
///
/// Refuses an unknown `AK_TLS_PQ` value and `AK_TLS_PQ=required` without
/// aws-lc-rs before installing anything: either could leave the process on
/// classical groups only, so it fails closed. Idempotent for the same
/// selection. Fails when a provider with a different group list is already the process default (something else
/// installed one first), because then the process would not run what the
/// settings say. Every entry point treats the failure as fatal.
pub fn install(selected: Selected) -> Result<&'static TlsSelection, String> {
    if let Some(unmet) = selected.selection.notes.iter().find(|n| {
        matches!(
            n,
            SelectionNote::PqRequiredUnmet(_) | SelectionNote::UnknownPq(_)
        )
    }) {
        return Err(note_message(unmet).1);
    }
    let Selected {
        selection,
        provider,
    } = selected;
    let wanted_backend = backend_name(&provider);
    let _ = provider.install_default();
    let installed: Arc<CryptoProvider> = CryptoProvider::get_default()
        .ok_or("no rustls crypto provider is installed")?
        .clone();
    let offered: Vec<NamedGroup> = installed.kx_groups.iter().map(|g| g.name()).collect();
    if offered != selection.kx_groups || backend_name(&installed) != wanted_backend {
        return Err(format!(
            "a different rustls crypto provider is already installed ({} offering {offered:?}; \
             {ENV_PROVIDER}={} needs {wanted_backend} offering {:?})",
            backend_name(&installed),
            selection.kind.as_str(),
            selection.kx_groups
        ));
    }
    let stored = INSTALLED.get_or_init(|| selection.clone());
    if *stored != selection {
        return Err(format!(
            "the TLS crypto provider was already selected as {} for this process",
            stored.kind.as_str()
        ));
    }
    Ok(stored)
}

/// Read [`ENV_PROVIDER`] and [`ENV_PQ`], then [`install`] the selection.
/// Call before anything opens a TLS connection.
pub fn install_process_provider() -> Result<&'static TlsSelection, String> {
    let provider = std::env::var(ENV_PROVIDER).ok();
    let pq = std::env::var(ENV_PQ).ok();
    install(select(provider.as_deref(), pq.as_deref()))
}

/// The selection this process installed, if any.
pub fn installed() -> Option<&'static TlsSelection> {
    INSTALLED.get()
}

/// Context for a failed outbound handshake while `required` is in effect
/// (#6806): the groups this process offered, so the log says why a peer
/// without ML-KEM may have been refused. `None` otherwise.
pub fn required_handshake_hint(error: &str) -> Option<String> {
    installed().and_then(|s| handshake_hint(s, error))
}

/// How rustls 0.23 displays the failures a group or version mismatch
/// produces: our own `PeerIncompatible` (`NoKxGroupsInCommon`,
/// `ServerDoesNotSupportTls12Or13`) and the alerts a peer sends for it.
const MISMATCH_ERRORS: [&str; 5] = [
    "peer is incompatible",
    "handshakefailure",
    "protocolversion",
    "insufficientsecurity",
    "illegalparameter",
];

pub(crate) fn handshake_hint(selection: &TlsSelection, error: &str) -> Option<String> {
    let error = error.to_ascii_lowercase();
    (selection.pq == PqMode::Required && MISMATCH_ERRORS.iter().any(|w| error.contains(w))).then(
        || {
            format!(
                "possible cause: {ENV_PQ}=required offers only {}, and a peer \
                 without it fails the handshake",
                selection.kx_groups_label()
            )
        },
    )
}

/// The log line for a note, and whether it is an error (else a warning).
fn note_message(note: &SelectionNote) -> (bool, String) {
    match note {
        SelectionNote::UnknownProvider(v) => (
            true,
            format!("{ENV_PROVIDER}={v:?} is not aws-lc-rs or ring; using ring"),
        ),
        SelectionNote::UnknownPq(v) => (
            true,
            format!(
                "{ENV_PQ}={v:?} is not on, off or required. Refusing to start; \
                 fix or unset {ENV_PQ}"
            ),
        ),
        SelectionNote::PqIgnoredUnderRing(v) => (
            false,
            format!(
                "{ENV_PQ}={v:?} is ignored: {ENV_PROVIDER}=ring offers no \
                 post-quantum group"
            ),
        ),
        SelectionNote::PqRequiredUnmet(p) => (
            true,
            format!(
                "{ENV_PQ}=required cannot be met with {ENV_PROVIDER}={p:?}: only \
                 aws-lc-rs offers the post-quantum hybrid. Refusing to start; \
                 unset {ENV_PROVIDER} or {ENV_PQ}"
            ),
        ),
    }
}

/// Log the selection once tracing is up: each note, then one info line with
/// the effective provider and groups.
pub fn log_selection(selection: &TlsSelection) {
    for note in &selection.notes {
        match note_message(note) {
            (true, msg) => tracing::error!("{msg}"),
            (false, msg) => tracing::warn!("{msg}"),
        }
    }
    tracing::info!(
        tls_provider = selection.kind.as_str(),
        tls_pq = selection.pq.as_str(),
        tls_kx_groups = %selection.kx_groups_label(),
        "rustls crypto provider installed (Redis and other rustls clients; \
         Postgres keeps ring, outbound HTTPS uses the linked OpenSSL)"
    );
}

/// Metric name of [`publish_metric`].
pub const METRIC: &str = "ak_tls_crypto_provider_info";

/// `ak_tls_crypto_provider_info{provider, pq, kx_groups} 1`, for dashboards
/// and the release-gate canary that asserts the provider in use.
pub fn publish_metric(selection: &TlsSelection) {
    metrics::gauge!(
        METRIC,
        "provider" => selection.kind.as_str(),
        "pq" => selection.pq.as_str(),
        "kx_groups" => selection.kx_groups_label(),
    )
    .set(1.0);
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    const MLKEM: [NamedGroup; 4] = [
        NamedGroup::X25519MLKEM768,
        NamedGroup::secp256r1MLKEM768,
        NamedGroup::MLKEM768,
        NamedGroup::MLKEM1024,
    ];
    /// P-384 first in every mode (#6806).
    const CLASSICAL: [NamedGroup; 3] = [
        NamedGroup::secp384r1,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
    ];
    const DEFAULT: [NamedGroup; 4] = [
        NamedGroup::X25519MLKEM768,
        NamedGroup::secp384r1,
        NamedGroup::X25519,
        NamedGroup::secp256r1,
    ];

    fn groups(selected: &Selected) -> Vec<NamedGroup> {
        selected
            .provider
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect()
    }

    fn backend(selected: &Selected) -> String {
        format!("{:?}", selected.provider.secure_random)
    }

    /// The 1.13.0 default (#6728): aws-lc-rs with the hybrid first.
    #[test]
    fn unset_is_aws_lc_rs_with_the_hybrid_first() {
        for (p, q) in [(None, None), (Some(""), Some("  ")), (None, Some(""))] {
            let s = select(p, q);
            assert_eq!(s.selection.kind, ProviderKind::AwsLcRs);
            assert_eq!(s.selection.pq, PqMode::On);
            assert_eq!(backend(&s), "AwsLcRs");
            assert_eq!(groups(&s), DEFAULT);
            assert!(s.selection.notes.is_empty());
        }
    }

    /// The rollback: the 1.12 provider, with P-384 moved to the front.
    #[test]
    fn ring_is_the_1_12_provider_with_p384_first() {
        for (p, q) in [(Some("ring"), None), (Some(" RING "), None)] {
            let s = select(p, q);
            assert_eq!(s.selection.kind, ProviderKind::Ring);
            assert_eq!(s.selection.pq, PqMode::Off);
            assert_eq!(backend(&s), "Ring");
            assert_eq!(groups(&s), CLASSICAL);
            assert!(s.selection.notes.is_empty());
            let main = rustls::crypto::ring::default_provider();
            assert_eq!(s.provider.cipher_suites.len(), main.cipher_suites.len());
            let mut sorted = groups(&s);
            let mut ring: Vec<NamedGroup> = main.kx_groups.iter().map(|g| g.name()).collect();
            sorted.sort_by_key(|g| u16::from(*g));
            ring.sort_by_key(|g| u16::from(*g));
            assert_eq!(sorted, ring, "reordered, nothing added or removed");
        }
    }

    #[test]
    fn aws_lc_rs_offers_the_hybrid_first_by_default_and_with_pq_on() {
        for q in [
            None,
            Some("on"),
            Some("ON"),
            Some("true"),
            Some("1"),
            Some(" yes "),
        ] {
            let s = select(Some("aws-lc-rs"), q);
            assert_eq!(s.selection.kind, ProviderKind::AwsLcRs, "{q:?}");
            assert_eq!(s.selection.pq, PqMode::On);
            assert_eq!(backend(&s), "AwsLcRs");
            assert_eq!(groups(&s), DEFAULT);
            assert_eq!(s.selection.kx_groups, groups(&s));
            assert!(s.selection.notes.is_empty());
        }
    }

    /// rustls's own aws-lc-rs default list always carries X25519MLKEM768;
    /// `off` must remove it and every other ML-KEM group.
    #[test]
    fn aws_lc_rs_with_pq_off_offers_no_mlkem_group_at_all() {
        let rustls_default: Vec<NamedGroup> = rustls::crypto::aws_lc_rs::default_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert!(rustls_default.contains(&NamedGroup::X25519MLKEM768));
        for q in ["off", "OFF", "false", "0", "no"] {
            let s = select(Some("AWS-LC-RS"), Some(q));
            assert_eq!(s.selection.kind, ProviderKind::AwsLcRs);
            assert_eq!(s.selection.pq, PqMode::Off);
            assert_eq!(groups(&s), CLASSICAL, "{q}");
            assert!(!groups(&s).iter().any(|g| MLKEM.contains(g)));
        }
    }

    /// The classical fallback puts P-384 ahead of X25519 and P-256 in every
    /// mode that has one (#6806), and drops none of them.
    #[test]
    fn classical_fallback_prefers_p384_in_every_mode() {
        for (p, q) in [
            (None, None),
            (Some("aws-lc-rs"), Some("on")),
            (None, Some("off")),
            (Some("ring"), None),
        ] {
            let classical: Vec<NamedGroup> = groups(&select(p, q))
                .into_iter()
                .filter(|g| !MLKEM.contains(g))
                .collect();
            assert_eq!(classical, CLASSICAL, "{p:?} {q:?}");
        }
    }

    /// The groups of the key shares in the first ClientHello a rustls client
    /// on `selected` sends.
    fn key_shares(selected: Selected) -> Vec<NamedGroup> {
        let config = rustls::ClientConfig::builder_with_provider(Arc::new(selected.provider))
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        let mut conn = rustls::ClientConnection::new(
            Arc::new(config),
            "peer.example".try_into().expect("server name"),
        )
        .expect("client connection");
        let mut wire = Vec::new();
        conn.write_tls(&mut wire).expect("ClientHello");
        let take = |b: &mut &[u8], n: usize| {
            let (head, rest) = b.split_at(n);
            *b = rest;
            head.to_vec()
        };
        let u16_at = |v: &[u8]| usize::from(u16::from_be_bytes([v[0], v[1]]));
        // record header, handshake header, version, random
        let mut b: &[u8] = &wire[5 + 4 + 2 + 32..];
        let n = usize::from(take(&mut b, 1)[0]);
        take(&mut b, n);
        let n = u16_at(&take(&mut b, 2));
        take(&mut b, n);
        let n = usize::from(take(&mut b, 1)[0]);
        take(&mut b, n);
        let n = u16_at(&take(&mut b, 2));
        let mut exts = &take(&mut b, n)[..];
        while !exts.is_empty() {
            let kind = u16_at(&take(&mut exts, 2));
            let n = u16_at(&take(&mut exts, 2));
            let body = take(&mut exts, n);
            if kind != 0x0033 {
                continue;
            }
            let mut shares = &body[2..];
            let mut groups = Vec::new();
            while !shares.is_empty() {
                let g = take(&mut shares, 2);
                groups.push(NamedGroup::from(u16::from_be_bytes([g[0], g[1]])));
                let n = u16_at(&take(&mut shares, 2));
                take(&mut shares, n);
            }
            return groups;
        }
        panic!("no key_share extension in the ClientHello");
    }

    /// One key share, for the first group: no free X25519 share beside the
    /// hybrid, which a key-share-first server (OpenSSL) would pick over
    /// P-384 (#6806).
    #[test]
    fn client_hello_carries_no_x25519_share_beside_the_hybrid() {
        for (p, q, want) in [
            (None, None, NamedGroup::X25519MLKEM768),
            (None, Some("required"), NamedGroup::X25519MLKEM768),
            (None, Some("off"), NamedGroup::secp384r1),
            (Some("ring"), None, NamedGroup::secp384r1),
        ] {
            assert_eq!(key_shares(select(p, q)), [want], "{p:?} {q:?}");
        }
    }

    #[test]
    fn hybrid_alone_is_the_aws_lc_rs_hybrid_apart_from_the_share() {
        let inner = rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
        assert_eq!(HYBRID_ALONE.name(), inner.name());
        assert_eq!(HYBRID_ALONE.fips(), inner.fips());
        for v in [ProtocolVersion::TLSv1_2, ProtocolVersion::TLSv1_3] {
            assert_eq!(
                HYBRID_ALONE.usable_for_version(v),
                inner.usable_for_version(v)
            );
        }
        assert!(inner.start().unwrap().hybrid_component().is_some());
        let ours = HYBRID_ALONE.start().unwrap();
        assert!(ours.hybrid_component().is_none());
        assert_eq!(ours.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(ours.pub_key().len(), inner.start().unwrap().pub_key().len());
    }

    /// `required` (#6806): the hybrid and nothing a classical-only peer could
    /// settle on.
    #[test]
    fn pq_required_offers_only_the_hybrid() {
        for q in ["required", " REQUIRED "] {
            let s = select(None, Some(q));
            assert_eq!(s.selection.kind, ProviderKind::AwsLcRs);
            assert_eq!(backend(&s), "AwsLcRs");
            assert_eq!(s.selection.pq, PqMode::Required);
            assert_eq!(groups(&s), [NamedGroup::X25519MLKEM768]);
            assert_eq!(s.selection.kx_groups, groups(&s));
            assert!(s.selection.notes.is_empty());
        }
        assert_eq!(
            select(Some("aws-lc-rs"), Some("required"))
                .selection
                .kx_groups_label(),
            "X25519MLKEM768"
        );
    }

    /// Only a group or version mismatch under `required` gets the hint
    /// (#6806), in the forms rustls 0.23.46 displays them.
    #[test]
    fn handshake_hint_only_under_required_and_only_for_handshakes() {
        let required = select(None, Some("required")).selection;
        let on = select(None, None).selection;
        let mismatches = [
            "received fatal alert: HandshakeFailure".to_string(),
            "received fatal alert: ProtocolVersion".to_string(),
            "received fatal alert: InsufficientSecurity".to_string(),
            "received fatal alert: IllegalParameter".to_string(),
            rustls::Error::PeerIncompatible(rustls::PeerIncompatible::NoKxGroupsInCommon)
                .to_string(),
            rustls::Error::PeerIncompatible(
                rustls::PeerIncompatible::ServerDoesNotSupportTls12Or13,
            )
            .to_string(),
        ];
        for tls in &mismatches {
            let hint = handshake_hint(&required, tls).unwrap_or_else(|| panic!("hint for {tls}"));
            assert!(
                hint.contains("AK_TLS_PQ=required offers only X25519MLKEM768"),
                "{hint}"
            );
            assert_eq!(handshake_hint(&on, tls), None);
        }
        for other in [
            "Connection refused (os error 61)",
            "received fatal alert: BadCertificate",
            "received fatal alert: CertificateRequired",
            "invalid peer certificate: UnknownIssuer",
        ] {
            assert_eq!(handshake_hint(&required, other), None, "{other}");
        }
    }

    /// ring has no hybrid, so `required` cannot be met there, nor with a
    /// mistyped provider that would fall back to ring: install refuses,
    /// which every entry point treats as fatal.
    #[test]
    fn pq_required_without_aws_lc_rs_refuses_to_install() {
        let before = installed().cloned();
        for (p, notes) in [
            ("ring", vec![SelectionNote::PqRequiredUnmet("ring".into())]),
            (
                "openssl",
                vec![
                    SelectionNote::UnknownProvider("openssl".into()),
                    SelectionNote::PqRequiredUnmet("openssl".into()),
                ],
            ),
        ] {
            let s = select(Some(p), Some("Required"));
            assert_eq!(s.selection.notes, notes, "{p}");
            let err = install(s).expect_err("required without aws-lc-rs must not install");
            assert!(err.contains("AK_TLS_PQ=required cannot be met"), "{err}");
            assert!(err.contains("Refusing to start"), "{err}");
        }
        assert_eq!(installed().cloned(), before, "nothing was installed");
    }

    #[test]
    fn unknown_provider_uses_ring_with_an_error_note() {
        let s = select(Some("openssl"), Some("on"));
        assert_eq!(s.selection.kind, ProviderKind::Ring);
        assert_eq!(groups(&s), CLASSICAL);
        assert_eq!(
            s.selection.notes,
            [SelectionNote::UnknownProvider("openssl".into())]
        );
        assert!(note_message(&s.selection.notes[0]).0, "logged at error");
    }

    /// A typo in `AK_TLS_PQ` (`require` for `required`) must not land on
    /// classical groups whatever the provider: install refuses it (#6806).
    #[test]
    fn unknown_pq_value_refuses_to_install() {
        let before = installed().cloned();
        for v in ["maybe", "require"] {
            for (p, mut notes) in [
                (None, vec![]),
                (Some("aws-lc-rs"), vec![]),
                (Some("ring"), vec![]),
                (
                    Some("openssl"),
                    vec![SelectionNote::UnknownProvider("openssl".into())],
                ),
            ] {
                notes.push(SelectionNote::UnknownPq(v.into()));
                let s = select(p, Some(v));
                assert_eq!(s.selection.notes, notes, "{p:?} {v}");
                let err = install(s).expect_err("an unknown AK_TLS_PQ must not install");
                assert!(err.contains(&format!("AK_TLS_PQ={v:?}")), "{err}");
                assert!(err.contains("not on, off or required"), "{err}");
                assert!(err.contains("Refusing to start"), "{err}");
            }
        }
        assert_eq!(installed().cloned(), before, "nothing was installed");
    }

    #[test]
    fn pq_under_ring_is_ignored_with_a_warning() {
        let s = select(Some("ring"), Some("on"));
        assert_eq!(s.selection.kind, ProviderKind::Ring);
        assert_eq!(s.selection.pq, PqMode::Off);
        assert_eq!(
            s.selection.notes,
            [SelectionNote::PqIgnoredUnderRing("on".into())]
        );
        let (error, msg) = note_message(&s.selection.notes[0]);
        assert!(!error, "logged at warn");
        assert!(msg.contains("AK_TLS_PROVIDER=ring"), "{msg}");
    }

    #[test]
    fn labels_name_the_effective_setting() {
        let s = select(Some("aws-lc-rs"), None).selection;
        assert_eq!(
            s.kx_groups_label(),
            "X25519MLKEM768,secp384r1,X25519,secp256r1"
        );
        assert_eq!(s.kind.as_str(), "aws-lc-rs");
        assert_eq!(
            select(Some("ring"), None).selection.kx_groups_label(),
            "secp384r1,X25519,secp256r1"
        );
        assert_eq!(PqMode::On.as_str(), "on");
        assert_eq!(PqMode::Off.as_str(), "off");
        assert_eq!(PqMode::Required.as_str(), "required");
        assert_eq!(ProviderKind::Ring.as_str(), "ring");
    }

    #[test]
    fn install_is_idempotent_and_refuses_a_conflicting_provider() {
        let first = install(select(Some("aws-lc-rs"), Some("off"))).expect("first install");
        assert_eq!(first.kind, ProviderKind::AwsLcRs);
        assert_eq!(installed(), Some(first));
        let again = install(select(Some("aws-lc-rs"), Some("off"))).expect("same again");
        assert_eq!(again, first);
        let err = install(select(Some("ring"), None)).expect_err("ring after aws-lc-rs");
        assert!(err.contains("already installed"), "{err}");
        let err = install(select(None, None)).expect_err("pq on after off");
        assert!(err.contains("already installed"), "{err}");
    }

    #[test]
    fn log_and_metric_do_not_panic_without_a_subscriber_or_recorder() {
        let s = select(Some("ring"), Some("on")).selection;
        log_selection(&s);
        publish_metric(&s);
        let s = select(Some("x"), None).selection;
        log_selection(&s);
    }

    /// The labels of the one [`METRIC`] series `s` publishes.
    fn metric_labels(s: &TlsSelection) -> Vec<(String, String)> {
        let recorder = metrics_util::debugging::DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        metrics::with_local_recorder(&recorder, || publish_metric(s));
        let snapshot = snapshotter.snapshot().into_vec();
        let (key, ..) = snapshot
            .iter()
            .find(|(k, ..)| k.key().name() == METRIC)
            .expect("metric recorded");
        key.key()
            .labels()
            .map(|l| (l.key().to_string(), l.value().to_string()))
            .collect()
    }

    #[test]
    fn metric_names_pq_required_and_the_hybrid_only_list() {
        let labels = metric_labels(&select(None, Some("required")).selection);
        assert!(labels.contains(&("pq".into(), "required".into())));
        assert!(labels.contains(&("kx_groups".into(), "X25519MLKEM768".into())));
    }

    #[test]
    fn metric_carries_provider_pq_and_groups() {
        let recorder = metrics_util::debugging::DebuggingRecorder::new();
        let snapshotter = recorder.snapshotter();
        let s = select(Some("aws-lc-rs"), None).selection;
        metrics::with_local_recorder(&recorder, || publish_metric(&s));
        let snapshot = snapshotter.snapshot().into_vec();
        let (key, _, _, value) = snapshot
            .iter()
            .find(|(k, ..)| k.key().name() == METRIC)
            .expect("metric recorded");
        let labels: Vec<(String, String)> = key
            .key()
            .labels()
            .map(|l| (l.key().to_string(), l.value().to_string()))
            .collect();
        assert!(labels.contains(&("provider".into(), "aws-lc-rs".into())));
        assert!(labels.contains(&("pq".into(), "on".into())));
        assert!(labels.contains(&(
            "kx_groups".into(),
            "X25519MLKEM768,secp384r1,X25519,secp256r1".into()
        )));
        match value {
            metrics_util::debugging::DebugValue::Gauge(v) => assert_eq!(v.into_inner(), 1.0),
            other => panic!("expected a gauge, got {other:?}"),
        }
    }
}
