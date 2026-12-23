//! The process-wide rustls crypto provider, chosen at startup (#6731).
//!
//! Every binary entry point (`run_server`, the `db-migrate` subcommand and the
//! `ak-mcp-introspector` binary) calls [`install_process_provider`] before it
//! opens a TLS connection. Two environment variables choose what it installs:
//!
//! | Setting | Provider | Key-exchange groups offered, in order |
//! |---|---|---|
//! | neither set (default), or `AK_TLS_PROVIDER=aws-lc-rs` | aws-lc-rs | X25519MLKEM768, X25519, secp256r1, secp384r1 |
//! | `AK_TLS_PQ=off` | aws-lc-rs | X25519, secp256r1, secp384r1 |
//! | `AK_TLS_PROVIDER=ring` | ring | X25519, secp256r1, secp384r1 (1.12 behaviour) |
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

use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::NamedGroup;

/// Chooses the provider: `aws-lc-rs` (default) or `ring` (the rollback).
pub const ENV_PROVIDER: &str = "AK_TLS_PROVIDER";
/// Under `aws-lc-rs`: `on` (default) offers the X25519MLKEM768 hybrid first,
/// `off` offers no ML-KEM group. Ignored, with a warning, under `ring`.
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

/// Something about the settings an operator should hear about once logging
/// is up (installation runs before tracing exists).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SelectionNote {
    /// `AK_TLS_PROVIDER` held something unknown; ring is used. Logged at error.
    UnknownProvider(String),
    /// `AK_TLS_PQ` held something unknown; ring is used. Logged at error.
    UnknownPq(String),
    /// `AK_TLS_PQ` was set under ring, which has no hybrid. Logged at warn.
    PqIgnoredUnderRing(String),
}

/// The effective setting, as installed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsSelection {
    pub kind: ProviderKind,
    /// Whether the X25519MLKEM768 hybrid is offered.
    pub pq: bool,
    /// The groups the provider offers, in order.
    pub kx_groups: Vec<NamedGroup>,
    pub notes: Vec<SelectionNote>,
}

impl TlsSelection {
    /// `X25519MLKEM768,X25519,secp256r1,secp384r1`: the form logs and the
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

fn parse_pq(value: &str) -> Option<bool> {
    match value {
        "on" | "true" | "1" | "yes" => Some(true),
        "off" | "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

/// The groups the aws-lc-rs provider offers for `pq`, in order.
fn aws_lc_rs_groups(pq: bool) -> Vec<&'static dyn SupportedKxGroup> {
    use rustls::crypto::aws_lc_rs::kx_group;
    let mut groups: Vec<&'static dyn SupportedKxGroup> = Vec::with_capacity(4);
    if pq {
        groups.push(kx_group::X25519MLKEM768);
    }
    groups.extend([kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]);
    groups
}

/// The ring provider, the one place this crate builds it.
///
/// rustls 0.23.48 deprecated `rustls::crypto::ring::default_provider` in favour
/// of aws-lc-rs. We keep ring on purpose: `AK_TLS_PROVIDER=ring` is the
/// operator's rollback switch (the 1.12 behaviour), and the Postgres path runs
/// on ring because sqlx builds its own ring config. Retiring ring belongs to
/// the PQC work in epic #6728, not to a dependency bump, so the deprecation is
/// allowed here and every caller goes through this function.
///
/// The key-exchange group order is pinned to what 1.12 shipped: X25519, then
/// secp256r1, then secp384r1. rustls 0.23.49 reordered ring's defaults to put
/// secp384r1 first. Following that would change what the rollback offers in
/// its ClientHello and what the crypto report shows, so the rollback would no
/// longer be the 1.12 behaviour. The Postgres connection is not covered: sqlx
/// builds its own `ring::default_provider()` inside its connector and has no
/// hook to take ours, so it follows the upstream order.
#[allow(deprecated)]
pub fn ring_provider() -> CryptoProvider {
    use rustls::crypto::ring::kx_group;
    CryptoProvider {
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
        ..rustls::crypto::ring::default_provider()
    }
}

fn ring_selected(notes: Vec<SelectionNote>) -> Selected {
    let provider = ring_provider();
    Selected {
        selection: TlsSelection {
            kind: ProviderKind::Ring,
            pq: false,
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
/// hybrid on. An unknown value of either variable falls back to ring, the
/// conservative choice for a mistyped rollback, and is reported as a note.
pub fn select(provider: Option<&str>, pq: Option<&str>) -> Selected {
    let pq_raw = setting(pq);
    match setting(provider).as_deref() {
        Some("ring") => {
            let notes = pq_raw
                .map(|v| vec![SelectionNote::PqIgnoredUnderRing(v)])
                .unwrap_or_default();
            ring_selected(notes)
        }
        None | Some("aws-lc-rs" | "aws_lc_rs") => {
            let pq_on = match pq_raw.as_deref() {
                None => true,
                Some(v) => match parse_pq(v) {
                    Some(on) => on,
                    None => return ring_selected(vec![SelectionNote::UnknownPq(v.to_string())]),
                },
            };
            let mut provider = rustls::crypto::aws_lc_rs::default_provider();
            provider.kx_groups = aws_lc_rs_groups(pq_on);
            Selected {
                selection: TlsSelection {
                    kind: ProviderKind::AwsLcRs,
                    pq: pq_on,
                    kx_groups: provider.kx_groups.iter().map(|g| g.name()).collect(),
                    notes: Vec::new(),
                },
                provider,
            }
        }
        Some(other) => ring_selected(vec![SelectionNote::UnknownProvider(other.to_string())]),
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
/// Idempotent for the same selection. Fails when a provider with a
/// different group list is already the process default (something else
/// installed one first), because then the process would not run what the
/// settings say. Every entry point treats the failure as fatal.
pub fn install(selected: Selected) -> Result<&'static TlsSelection, String> {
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

/// The log line for a note, and whether it is an error (else a warning).
fn note_message(note: &SelectionNote) -> (bool, String) {
    match note {
        SelectionNote::UnknownProvider(v) => (
            true,
            format!("{ENV_PROVIDER}={v:?} is not aws-lc-rs or ring; using ring"),
        ),
        SelectionNote::UnknownPq(v) => {
            (true, format!("{ENV_PQ}={v:?} is not on or off; using ring"))
        }
        SelectionNote::PqIgnoredUnderRing(v) => (
            false,
            format!(
                "{ENV_PQ}={v:?} is ignored: {ENV_PROVIDER}=ring offers no \
                 post-quantum group"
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
        tls_pq = selection.pq,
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
    let pq = if selection.pq { "on" } else { "off" };
    metrics::gauge!(
        METRIC,
        "provider" => selection.kind.as_str(),
        "pq" => pq,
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
    const CLASSICAL: [NamedGroup; 3] = [
        NamedGroup::X25519,
        NamedGroup::secp256r1,
        NamedGroup::secp384r1,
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
            assert!(s.selection.pq);
            assert_eq!(backend(&s), "AwsLcRs");
            assert_eq!(
                groups(&s),
                [
                    NamedGroup::X25519MLKEM768,
                    NamedGroup::X25519,
                    NamedGroup::secp256r1,
                    NamedGroup::secp384r1,
                ]
            );
            assert!(s.selection.notes.is_empty());
        }
    }

    /// The rollback: exactly what 1.12 installed.
    #[test]
    fn ring_is_the_1_12_provider_unchanged() {
        for (p, q) in [(Some("ring"), None), (Some(" RING "), None)] {
            let s = select(p, q);
            assert_eq!(s.selection.kind, ProviderKind::Ring);
            assert!(!s.selection.pq);
            assert_eq!(backend(&s), "Ring");
            assert_eq!(groups(&s), CLASSICAL);
            assert!(s.selection.notes.is_empty());
            let main = ring_provider();
            assert_eq!(s.provider.cipher_suites.len(), main.cipher_suites.len());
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
            assert!(s.selection.pq);
            assert_eq!(backend(&s), "AwsLcRs");
            assert_eq!(
                groups(&s),
                [
                    NamedGroup::X25519MLKEM768,
                    NamedGroup::X25519,
                    NamedGroup::secp256r1,
                    NamedGroup::secp384r1,
                ]
            );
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
            assert!(!s.selection.pq);
            assert_eq!(groups(&s), CLASSICAL, "{q}");
            assert!(!groups(&s).iter().any(|g| MLKEM.contains(g)));
        }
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

    #[test]
    fn unknown_pq_value_uses_ring_with_an_error_note() {
        let s = select(None, Some("maybe"));
        assert_eq!(s.selection.kind, ProviderKind::Ring);
        assert_eq!(groups(&s), CLASSICAL);
        assert_eq!(
            s.selection.notes,
            [SelectionNote::UnknownPq("maybe".into())]
        );
        assert!(note_message(&s.selection.notes[0]).0, "logged at error");
    }

    #[test]
    fn pq_under_ring_is_ignored_with_a_warning() {
        let s = select(Some("ring"), Some("on"));
        assert_eq!(s.selection.kind, ProviderKind::Ring);
        assert!(!s.selection.pq);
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
            "X25519MLKEM768,X25519,secp256r1,secp384r1"
        );
        assert_eq!(s.kind.as_str(), "aws-lc-rs");
        assert_eq!(
            select(Some("ring"), None).selection.kx_groups_label(),
            "X25519,secp256r1,secp384r1"
        );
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
            "X25519MLKEM768,X25519,secp256r1,secp384r1".into()
        )));
        match value {
            metrics_util::debugging::DebugValue::Gauge(v) => assert_eq!(v.into_inner(), 1.0),
            other => panic!("expected a gauge, got {other:?}"),
        }
    }
}
