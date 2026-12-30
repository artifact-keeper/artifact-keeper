use async_trait::async_trait;
use bytes::Bytes;
use serde::Deserialize;
use std::sync::{Arc, Mutex};
use tracing::{info, warn};

use crate::error::{AppError, Result};
use crate::models::artifact::{Artifact, ArtifactMetadata};
use crate::models::user::User;
use crate::services::auth_service::AuthService;
use crate::services::scanner_adapter_client::{
    adapter_reports_too_large, adapter_status_is_unreachable, initial_adapter_ready_wait,
    log_adapter_ready_outcome, probe_adapter_ready, wait_until_adapter_ready,
    with_adapter_resubmits, AdapterAttemptError, AdapterAuth, AdapterPollClock, AdapterReadyWait,
    AdapterResubmit,
};
use crate::services::scanner_service::{ScanOutput, ScanTarget, Scanner};

#[cfg(test)]
use crate::models::security::RawFinding;
#[cfg(test)]
use crate::services::scanner_service::convert_trivy_findings;

// ---------------------------------------------------------------------------
// Trivy JSON report structures
//
// These are retained as the *internal* canonical report shape because
// `TrivyFsScanner` and `IncusScanner` still drive the trivy server directly
// (CLI `--server` / dir-mode) and deserialize this exact JSON, and because the
// shared `scanner_service::convert_trivy_findings` / `convert_trivy_packages`
// converters consume it. The container `ImageScanner` no longer produces this
// from a trivy server: it talks to a Harbor scanner-adapter (below) and maps
// the adapter's report INTO this shape so the conversion + dashboards
// (source = 'trivy') stay byte-for-byte compatible.
// ---------------------------------------------------------------------------
#[derive(Debug, Deserialize)]
pub struct TrivyReport {
    #[serde(rename = "Results", default)]
    pub results: Vec<TrivyResult>,
}

#[derive(Debug, Deserialize)]
pub struct TrivyResult {
    #[serde(rename = "Target")]
    pub target: String,
    #[serde(rename = "Class", default)]
    pub class: String,
    #[serde(rename = "Type", default)]
    pub result_type: String,
    #[serde(rename = "Vulnerabilities", default)]
    pub vulnerabilities: Option<Vec<TrivyVulnerability>>,
    /// Populated when Trivy is invoked with `--list-all-pkgs`. Lists every
    /// package the scanner enumerated for this target, including ones with
    /// no known vulnerabilities, so SBOM generation (#903) can reflect the
    /// full dependency tree rather than only the CVE-bearing subset.
    #[serde(rename = "Packages", default)]
    pub packages: Option<Vec<TrivyPackage>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TrivyVulnerability {
    #[serde(rename = "VulnerabilityID")]
    pub vulnerability_id: String,
    #[serde(rename = "PkgName")]
    pub pkg_name: String,
    #[serde(rename = "InstalledVersion")]
    pub installed_version: String,
    #[serde(rename = "FixedVersion")]
    pub fixed_version: Option<String>,
    #[serde(rename = "Severity")]
    pub severity: String,
    #[serde(rename = "Title")]
    pub title: Option<String>,
    #[serde(rename = "Description")]
    pub description: Option<String>,
    #[serde(rename = "PrimaryURL")]
    pub primary_url: Option<String>,
}

/// A package entry from a Trivy `Packages` block. Only fields used by
/// inventory persistence are deserialized; everything else (DependsOn,
/// SrcVersion, Layer, etc.) is dropped silently via the default
/// `deny_unknown_fields` policy being absent.
#[derive(Debug, Clone, Deserialize)]
pub struct TrivyPackage {
    #[serde(rename = "Name", default)]
    pub name: String,
    #[serde(rename = "Version", default)]
    pub version: String,
    /// Trivy emits `Licenses` as an array of strings. Multi-license packages
    /// produce multiple entries; persistence joins them with `" AND "`
    /// because every detected license applies (#3866).
    #[serde(rename = "Licenses", default)]
    pub licenses: Option<Vec<String>>,
    #[serde(rename = "Identifier", default)]
    pub identifier: Option<TrivyPackageIdentifier>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TrivyPackageIdentifier {
    #[serde(rename = "PURL", default)]
    pub purl: Option<String>,
}

// ---------------------------------------------------------------------------
// Harbor Pluggable Scanner API v1 report structures
//
// https://github.com/goharbor/pluggable-scanner-spec — the `harbor-scanner-trivy`
// adapter (and any other Harbor-compatible adapter) returns this shape from
// GET /api/v1/scan/{id}/report. Only the fields we map into `TrivyReport` are
// deserialized; unknown fields (`artifact`, `severity` aggregate, CVSS blocks)
// are ignored.
// ---------------------------------------------------------------------------

/// Response body of `POST /api/v1/scan` — the adapter accepts the scan and
/// returns the opaque id used to fetch the report.
#[derive(Debug, Deserialize)]
struct HarborScanResponse {
    id: String,
}

/// Top-level Harbor vulnerability report (`version=1.1`).
#[derive(Debug, Deserialize)]
pub struct HarborScanReport {
    #[serde(default)]
    pub scanner: Option<HarborScanner>,
    #[serde(default)]
    pub vulnerabilities: Vec<HarborVulnerability>,
    /// Trivy vulnerability-DB metadata (#3014). An Artifact Keeper adapter
    /// extension to the Harbor report, absent from older adapters and from
    /// third-party Harbor scanners (then `None`, stored as NULL). Raw JSON,
    /// parsed leniently, so a foreign shape can never fail the scan.
    #[serde(default)]
    pub vulnerability_db: Option<serde_json::Value>,
}

/// Identifies the scanner that produced the report. Feeds
/// `Scanner::version()` now that the in-image trivy CLI (and its
/// `trivy --version` probe) is gone (#2059).
#[derive(Debug, Deserialize)]
pub struct HarborScanner {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
}

/// A single Harbor vulnerability row.
#[derive(Debug, Deserialize)]
pub struct HarborVulnerability {
    pub id: String,
    #[serde(default)]
    pub package: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub fix_version: Option<String>,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub links: Option<Vec<String>>,
}

/// Normalize a Harbor severity token to the trivy severity vocabulary the
/// shared converter understands. Harbor adds `Negligible` (mapped to `Low`)
/// and `Unknown` (mapped to `Unknown`, which the converter's classifier does
/// not recognise and therefore files at the fail-closed unrecognised bucket,
/// `High` as of #3306). All other tokens (Critical/High/Medium/Low/None) pass
/// through unchanged. Pure fn so it is covered without a network.
fn normalize_harbor_severity(sev: &str) -> String {
    match sev.to_ascii_lowercase().as_str() {
        // Deliberately mapped UP to `Low` rather than passed through to
        // `Severity::from_scanner_token`, which buckets `negligible` at
        // `Info`. Left alone by #3294, which was scoped not to change what
        // blocks: `Low` violates a `max_severity = 'low'` policy and `Info`
        // violates nothing, so reconciling the two would RELAX a gate. That
        // leaves two `Negligible` mappings in the tree — Grype's at `Info`,
        // Harbor's at `Low` — to be reconciled with #3243 stage 2, which
        // decides the disposition of the `Info` bucket for blocking.
        "negligible" => "Low".to_string(),
        // Empty severity is normalized to `Unknown`. `Unknown` itself is
        // intentionally passed through: the classifier does not recognise it
        // and files it at `UNRECOGNIZED_SCANNER_SEVERITY` (`High` as of
        // #3306), so an ungraded finding fails closed at severity gates.
        "" => "Unknown".to_string(),
        _ => sev.to_string(),
    }
}

/// Map a Harbor scan report into the internal [`TrivyReport`] shape so the
/// shared `convert_trivy_findings` / `ScanOutput::from_trivy_report`
/// conversion (and the `source = 'trivy'` dashboards) are reused verbatim —
/// no duplicated severity mapping. Pure fn: fully unit-testable.
fn harbor_report_to_trivy(report: &HarborScanReport, target: &str) -> TrivyReport {
    let vulnerabilities: Vec<TrivyVulnerability> = report
        .vulnerabilities
        .iter()
        .map(|v| TrivyVulnerability {
            vulnerability_id: v.id.clone(),
            pkg_name: v.package.clone(),
            installed_version: v.version.clone(),
            fixed_version: v.fix_version.clone(),
            severity: normalize_harbor_severity(&v.severity),
            // Leave the title empty so the converter synthesizes
            // "<id> in <pkg>" exactly as it does for native trivy rows.
            title: None,
            description: v.description.clone(),
            primary_url: v.links.as_ref().and_then(|l| l.first()).cloned(),
        })
        .collect();

    TrivyReport {
        results: vec![TrivyResult {
            target: target.to_string(),
            class: "os-pkgs".to_string(),
            result_type: String::new(),
            vulnerabilities: if vulnerabilities.is_empty() {
                None
            } else {
                Some(vulnerabilities)
            },
            // Harbor's vulnerability report (v1.1) does not enumerate the full
            // package inventory, so there is no Packages block to map. Image
            // SBOM inventory continues to come from the grype path.
            packages: None,
        }],
    }
}

/// A resolved Harbor scan target: the registry-relative repository path and
/// the digest. Produced by [`build_adapter_scan_artifact`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AdapterScanArtifact {
    /// `<repo_key>/<name>` (or bare `<name>` for the legacy keyless path).
    pub repository: String,
    pub digest: String,
}

/// Build the Harbor `artifact` target for a stored OCI manifest.
///
/// The image name comes from the path, the digest from the stored bytes
/// ([`own_scan_digest`](crate::services::scanner_service::own_scan_digest)): a
/// multi-arch index resolves to a concrete child platform (#1971), anything
/// else to the artifact's own digest. The owning `repository_key` is prepended
/// so the adapter pulls Artifact Keeper's own stored image rather than a
/// same-named public image. Pure fn: no network, fully unit-testable.
pub(crate) fn build_adapter_scan_artifact(
    artifact: &Artifact,
    repository_key: Option<&str>,
    body: &[u8],
) -> Option<AdapterScanArtifact> {
    let (name, _) = crate::services::scanner_service::parse_oci_manifest_path(&artifact.path)?;
    let repository = match repository_key {
        Some(key) => format!("{}/{}", key, name),
        None => name.to_string(),
    };
    Some(AdapterScanArtifact {
        repository,
        digest: crate::services::scanner_service::own_scan_digest(body, &artifact.checksum_sha256),
    })
}

/// `host[:port]` of a URL-ish string (scheme optional). IPv6 hosts keep their
/// brackets. Pure fn.
fn url_host_port(url: &str) -> Option<(String, u16)> {
    let candidate = if url.contains("://") {
        url.to_string()
    } else {
        format!("http://{}", url)
    };
    let parsed = url::Url::parse(&candidate).ok()?;
    let host = parsed.host_str()?.to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);
    Some((host, port))
}

/// True when `host` (with or without IPv6 brackets) is a loopback name or
/// address. Loopback is per-network-namespace: it never names this backend
/// from inside a different container. Pure fn.
fn host_is_loopback(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost")
        || bare
            .parse::<std::net::IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false)
}

/// The local IP this host would use to reach `host:port`. `None` when the host
/// does not resolve or no route exists.
///
/// Name resolution goes through `tokio::net::lookup_host` rather than
/// `std::net::ToSocketAddrs`: the latter is a blocking libc `getaddrinfo`, and
/// this function is reached from `run_image_scan` on every container scan —
/// now on the DEFAULT path, not just a configured one. A slow or unreachable
/// nameserver would park a tokio worker for the whole resolver budget
/// (`resolv.conf` defaults: 5s × 2 attempts), which is the worker-starvation
/// shape this codebase has been bitten by before. The route lookup itself
/// stays synchronous because it does no I/O — see [`local_ip_for`].
async fn local_ip_toward(host: &str, port: u16) -> Option<std::net::IpAddr> {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addrs: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host((bare, port)).await.ok()?.collect();
    local_ip_for(&addrs)
}

/// Route-lookup half of [`local_ip_toward`], kept sync and separate: binding an
/// unbound UDP socket and `connect`ing it to an already-resolved address only
/// asks the kernel which source address the route to `addr` would use. No
/// packet is sent, no name is resolved, and nothing blocks. Pure w.r.t. the
/// network stack's routing table.
fn local_ip_for(addrs: &[std::net::SocketAddr]) -> Option<std::net::IpAddr> {
    use std::net::UdpSocket;
    for addr in addrs {
        let bind = if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        };
        if let Ok(sock) = UdpSocket::bind(bind) {
            if sock.connect(addr).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    return Some(local.ip());
                }
            }
        }
    }
    None
}

/// This backend's own listening port, from `BIND_ADDRESS` (`host:port`,
/// default `0.0.0.0:8080` — mirrors `Config::from_env`).
fn own_listen_port() -> u16 {
    std::env::var("BIND_ADDRESS")
        .ok()
        .and_then(|addr| addr.rsplit_once(':').and_then(|(_, p)| p.parse().ok()))
        .unwrap_or(8080)
}

/// Pure decision core of [`adapter_visible_registry_url`]: given the adapter's
/// host, the local address routed *toward that adapter*, and this backend's
/// listening port, decide what to advertise. `None` means "keep the caller's
/// historical loopback fallback".
///
/// Every input is a parameter precisely so a test can assert a KNOWN expected
/// URL instead of recomputing the expectation with the production route
/// helper — an expectation derived from the code under test cannot fail on a
/// wrong derivation.
fn build_adapter_registry_url(
    adapter_host: &str,
    local_ip: Option<std::net::IpAddr>,
    own_port: u16,
) -> Option<String> {
    if host_is_loopback(adapter_host) {
        // Loopback is per-network-namespace, so treating it as "the adapter
        // shares mine" is right for the topologies that actually produce a
        // loopback adapter host in practice: `cargo run` next to a local
        // adapter, or `network_mode: host`.
        //
        // It is NOT right for an adapter container published on loopback
        // (`docker run -p 127.0.0.1:8081:8080 …scanner-adapter`): the backend
        // reaches it over loopback, but inside the adapter's own netns
        // `localhost:8080` is the adapter's Go server — the #3169 failure.
        // Nothing observable at this point distinguishes the two cases, so the
        // behaviour is unchanged and the assumption is logged instead of left
        // silent (the substitution branch already logs; this one did not).
        info!(
            "No registry endpoint configured; scanner adapter host {} is loopback, so \
             advertising the historical http://localhost:8080 for image pulls. If the \
             adapter is a SEPARATE container reached through a published loopback port \
             rather than sharing this network namespace, that URL resolves to the adapter \
             itself and every image scan fails (#3169) — set TRIVY_ADAPTER_REGISTRY_URL to \
             an address the adapter container can reach this backend on.",
            adapter_host
        );
        return None;
    }
    match local_ip {
        Some(ip) if ip.is_loopback() => {
            // The adapter name resolved to a loopback alias after all; a
            // loopback registry URL is then no worse than the substitution.
            info!(
                "No registry endpoint configured; the route toward scanner adapter {} is \
                 loopback, so advertising the historical http://localhost:8080 for image \
                 pulls. Set TRIVY_ADAPTER_REGISTRY_URL if the adapter cannot reach this \
                 backend on loopback (#3169).",
                adapter_host
            );
            None
        }
        Some(std::net::IpAddr::V4(v4)) => Some(format!("http://{}:{}", v4, own_port)),
        Some(std::net::IpAddr::V6(v6)) => Some(format!("http://[{}]:{}", v6, own_port)),
        None => {
            info!(
                "No registry endpoint configured and no route could be derived toward \
                 scanner adapter {}, so advertising the historical http://localhost:8080 \
                 for image pulls. Set TRIVY_ADAPTER_REGISTRY_URL if the adapter cannot \
                 reach this backend on loopback (#3169).",
                adapter_host
            );
            None
        }
    }
}

/// Registry URL for a *remote* scanner adapter when no registry endpoint is
/// configured: this backend's own address as routed toward the adapter, with
/// the backend's listening port. Returns `None` (caller keeps the loopback
/// dev fallback) when the adapter itself is loopback — i.e. it shares this
/// network namespace, where `localhost` is correct — or when the adapter host
/// cannot be resolved/routed. Each `None` branch logs its reason; see
/// [`build_adapter_registry_url`].
async fn adapter_visible_registry_url(adapter_url: &str) -> Option<String> {
    let Some((host, port)) = url_host_port(adapter_url) else {
        warn!(
            "Scanner adapter URL {} has no parseable host; keeping the historical \
             http://localhost:8080 registry URL for image pulls",
            adapter_url
        );
        return None;
    };
    // Skip the resolver entirely for a loopback adapter — the decision does not
    // depend on it, and this is the default `cargo run` path.
    let local_ip = if host_is_loopback(&host) {
        None
    } else {
        local_ip_toward(&host, port).await
    };
    build_adapter_registry_url(&host, local_ip, own_listen_port())
}

/// Steps 1 and 2 of [`ImageScanner::registry_url`]: the registry URL image
/// scans send when an operator configured one, `None` otherwise. Filesystem
/// uploads name their adapter client after it (#6635).
pub(crate) fn configured_adapter_registry_url() -> Option<String> {
    if let Some(explicit) = std::env::var("TRIVY_ADAPTER_REGISTRY_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
    {
        return Some(
            if explicit.starts_with("http://") || explicit.starts_with("https://") {
                explicit
            } else {
                format!("http://{}", explicit)
            },
        );
    }
    crate::services::grype_scanner::configured_registry_host()
        .map(|host| format!("http://{}", host))
}

/// Container image scanner that delegates to a Harbor Pluggable Scanner API v1
/// adapter (e.g. `harbor-scanner-trivy`) over HTTP.
///
/// FAIL-CLOSED contract (#2088): every adapter error — unreachable, non-2xx,
/// timeout, or a report that never becomes ready within the scan budget —
/// surfaces as `Err(AppError::BadGateway)` so the orchestrator marks the scan
/// `failed`. This scanner MUST NEVER return `Ok` with empty findings on an
/// error path: a silent zero-finding completion is exactly the false-clean
/// regression #2088 tracks (the old trivy-server Twirp `Scan` call returned an
/// empty result that was mapped to "completed, 0 findings").
///
/// One adapter outcome is not a gateway error: an image the adapter refused
/// as over its `SCANNER_MAX_IMAGE_BYTES` (#5909) is
/// `Err(AppError::UnprocessableEntity)` carrying the adapter's "not scanned:
/// image too large" reason. It is still an `Err`, so the scan is `failed`.
pub struct ImageScanner {
    /// Base URL of the Harbor scanner adapter, e.g. `http://trivy:8090`.
    adapter_url: String,
    /// How long to wait for `/probe/ready` before each scan submission
    /// (#5945, `SCANNER_ADAPTER_READY_TIMEOUT_SECS`).
    ready_wait: AdapterReadyWait,
    http: reqwest::Client,
    /// Dedicated client with redirects disabled so a `302 Found` "report not
    /// ready" response from the adapter is observed rather than followed.
    poll_http: reqwest::Client,
    /// Optional token minter for private-repo pulls. When both an
    /// `AuthService` and a system scan identity are wired, each scan request
    /// carries a short-lived scoped JWT as `registry.authorization` so the
    /// adapter can pull internal/private images. Absent in the default
    /// (anonymous) wiring; provisioning a scanner service account to populate
    /// it is an ops follow-up (see PR notes).
    auth: Option<Arc<AuthService>>,
    scan_identity: Option<User>,
    /// TTL (seconds) for the per-repo scan token minted for each scan request
    /// (config `scan_token_ttl_seconds`). Only consulted when a minter is
    /// wired.
    scan_token_ttl_seconds: i64,
    /// Scanner version reported by the adapter on the most recent successful
    /// scan (e.g. `trivy-0.71.2`). The in-image `trivy --version` probe is
    /// gone (#2059), so this is the only available provenance.
    last_scanner_version: Mutex<Option<String>>,
    /// Bearer token sent on every adapter request (#5948); an unusable one
    /// fails every scan at the readiness gate.
    adapter_auth: AdapterAuth,
}

impl ImageScanner {
    pub fn new(adapter_url: String) -> Self {
        Self::with_auth(adapter_url, AdapterAuth::from_env())
    }

    /// Build a scanner that authenticates to the adapter with `auth`
    /// (#5948, `TRIVY_ADAPTER_TOKEN`).
    pub(crate) fn with_auth(adapter_url: String, auth: AdapterAuth) -> Self {
        Self {
            adapter_url,
            ready_wait: initial_adapter_ready_wait(),
            http: auth
                .apply(crate::services::http_client::internal_service_client_builder())
                .timeout(std::time::Duration::from_secs(300))
                .build()
                .unwrap_or_default(),
            poll_http: auth
                .apply(crate::services::http_client::internal_service_client_builder())
                .redirect(reqwest::redirect::Policy::none())
                .timeout(std::time::Duration::from_secs(30))
                .build()
                .unwrap_or_default(),
            auth: None,
            scan_identity: None,
            scan_token_ttl_seconds: 300,
            last_scanner_version: Mutex::new(None),
            adapter_auth: auth,
        }
    }

    /// Override the readiness wait (tests).
    #[cfg(test)]
    pub(crate) fn with_ready_wait(mut self, wait: AdapterReadyWait) -> Self {
        self.ready_wait = wait;
        self
    }

    /// Attach a token minter so private-repo image pulls carry a short-lived
    /// scoped JWT in `registry.authorization`. The identity is a scanner /
    /// system account; the token is minted per scan via
    /// `AuthService::generate_scan_token` — pinned to the repository being
    /// scanned and short-lived (`ttl_seconds`) — and is NEVER logged.
    #[must_use]
    pub fn with_token_minter(
        mut self,
        auth: Arc<AuthService>,
        identity: User,
        ttl_seconds: i64,
    ) -> Self {
        self.auth = Some(auth);
        self.scan_identity = Some(identity);
        self.scan_token_ttl_seconds = ttl_seconds;
        self
    }

    /// Check if this artifact is an OCI/Docker image manifest. Thin wrapper
    /// around the shared [`crate::services::scanner_service::is_oci_image_artifact`]
    /// helper so the predicate has one source of truth.
    fn is_container_image(artifact: &Artifact) -> bool {
        crate::services::scanner_service::is_oci_image_artifact(artifact)
    }

    /// Registry base URL the adapter should pull from, in precedence order:
    ///
    /// 1. `TRIVY_ADAPTER_REGISTRY_URL` — dedicated override for the adapter
    ///    path (full URL, scheme preserved; a bare `host[:port]` gets
    ///    `http://`). Lets operators point the adapter at a different endpoint
    ///    (e.g. a TLS edge) without re-pointing grype.
    /// 2. The shared grype chain (`AK_GRYPE_REGISTRY_HOST` /
    ///    `PEER_PUBLIC_ENDPOINT`) when *explicitly configured* — scheme and
    ///    credentials stripped, `http://` re-added, exactly as before.
    /// 3. Nothing configured: the historical `http://localhost:8080` dev
    ///    fallback is only correct when the adapter shares this process's
    ///    network namespace (`cargo run` + local adapter). In the documented
    ///    compose topology the adapter is a SEPARATE container that itself
    ///    listens on `:8080` (`SCANNER_ADAPTER_ADDR`), so handing it a
    ///    loopback registry URL makes trivy dial the adapter *itself* and
    ///    every image scan fails with "unable to find the specified image"
    ///    (#3169). When the adapter host is non-loopback, advertise this
    ///    backend's own address on the interface that routes toward the
    ///    adapter instead.
    async fn registry_url(&self) -> String {
        if let Some(url) = configured_adapter_registry_url() {
            return url;
        }

        match adapter_visible_registry_url(&self.adapter_url).await {
            Some(url) => {
                info!(
                    "No registry endpoint configured (TRIVY_ADAPTER_REGISTRY_URL / \
                     AK_GRYPE_REGISTRY_HOST / PEER_PUBLIC_ENDPOINT); scanner adapter at {} \
                     is remote, so advertising this backend as {} for image pulls",
                    self.adapter_url, url
                );
                url
            }
            None => format!(
                "http://{}",
                crate::services::grype_scanner::resolve_registry_host()
            ),
        }
    }

    /// Mint the `registry.authorization` value for a scan request, or `None`
    /// for an anonymous pull. The token is short-lived (`scan_token_ttl_seconds`)
    /// and scoped to exactly the repository being scanned (`repo_key`, matched
    /// against the OCI pull handler's `scan_pull_repo` gate), so a leaked scan
    /// token cannot pull any other repository. NEVER log the result.
    fn registry_authorization(&self, repo_key: &str) -> Option<String> {
        match (&self.auth, &self.scan_identity) {
            (Some(auth), Some(user)) => {
                match auth.generate_scan_token(user, repo_key, self.scan_token_ttl_seconds) {
                    Ok(token) => Some(format!("Bearer {}", token)),
                    Err(e) => {
                        // Token minting failure degrades to an anonymous pull
                        // rather than failing the scan outright: the scan still
                        // fails-closed downstream if the (now anonymous) pull is
                        // rejected by the adapter. Do not include the error's
                        // token material.
                        warn!("Image scan registry token minting failed: {}", e);
                        None
                    }
                }
            }
            _ => None,
        }
    }

    /// Best-effort manifest media type for the Harbor request. Uses the stored
    /// content type when it is a recognised manifest media type, otherwise
    /// defaults to the Docker v2 manifest type the adapter accepts.
    fn manifest_mime_type(content_type: &str) -> String {
        if content_type.contains("manifest") || content_type.contains("image.index") {
            content_type.to_string()
        } else {
            "application/vnd.docker.distribution.manifest.v2+json".to_string()
        }
    }

    /// Build the JSON body for `POST /api/v1/scan`.
    fn build_scan_request(
        registry_url: &str,
        authorization: Option<&str>,
        artifact: &AdapterScanArtifact,
        mime_type: &str,
    ) -> serde_json::Value {
        let mut registry = serde_json::json!({ "url": registry_url });
        if let Some(auth) = authorization {
            registry["authorization"] = serde_json::Value::String(auth.to_string());
        }

        let mut body = serde_json::json!({
            "registry": registry,
            "artifact": {
                "repository": artifact.repository,
                "digest": artifact.digest,
                "mime_type": mime_type,
            },
        });
        // #5947: a DB-update rescan asks the adapter for its background band.
        if crate::services::scan_queue::in_background_band() {
            let (key, value) = crate::services::scan_queue::BACKGROUND_PRIORITY_FIELD;
            body[key] = serde_json::Value::String(value.to_string());
        }
        body
    }

    /// Total wall-clock budget for polling the report. Kept under the 300s
    /// client timeout so we surface a descriptive BadGateway rather than a
    /// raw reqwest timeout.
    const REPORT_POLL_BUDGET: std::time::Duration = std::time::Duration::from_secs(280);
    /// Default delay between report polls when the adapter does not send a
    /// `Refresh-After` header.
    const REPORT_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

    /// Adapter readiness gate. Returns `Ok(())` once `/probe/ready` responds
    /// 2xx, otherwise `Err(AppError::BadGateway)` so the orchestrator marks
    /// the scan FAILED rather than silently completing with zero findings
    /// (#888 / #2088). Three attempts with 500 ms between them, or, with
    /// `SCANNER_ADAPTER_READY_TIMEOUT_SECS` set, as many as fit in that
    /// budget (#5945). Every failed attempt counts
    /// `ak_scanner_health_check_failures_total{scanner="trivy"}` with reason
    /// `unreachable` or `unhealthy`, as before.
    async fn check_adapter_health(&self) -> Result<()> {
        if let Some(why) = self.adapter_auth.unusable() {
            return Err(AppError::BadGateway(format!(
                "Scanner adapter at {} cannot be called: {}",
                self.adapter_url, why
            )));
        }
        let url = format!("{}/probe/ready", self.adapter_url);
        let wait = crate::services::scanner_adapter_client::effective_ready_wait(self.ready_wait);
        let fixed = wait == AdapterReadyWait::Fixed;
        let started = tokio::time::Instant::now();
        let outcome = wait_until_adapter_ready(
            wait,
            |t| probe_adapter_ready(&self.http, &url, t),
            |attempt, kind, detail| {
                crate::services::metrics_service::record_scanner_health_check_failure(
                    "trivy",
                    kind.metric_reason(),
                );
                let msg = format!(
                    "Scanner adapter at {} is {}: {}",
                    self.adapter_url,
                    kind.describe(),
                    detail
                );
                if fixed {
                    warn!(
                        "Scanner adapter /probe/ready attempt {} failed: {}",
                        attempt, msg
                    );
                } else {
                    tracing::debug!(
                        "Scanner adapter /probe/ready attempt {} failed: {}",
                        attempt,
                        msg
                    );
                }
            },
        )
        .await;
        if !fixed {
            log_adapter_ready_outcome(&self.adapter_url, started, &outcome);
        }
        if outcome.is_err() {
            // #5994: a queued scan retries this later; inline scans ignore it.
            crate::services::scan_queue::note_engine_unavailable();
        }
        outcome.map(|_| ()).map_err(|f| {
            AppError::BadGateway(format!(
                "Scanner adapter at {} is {}{}: {}",
                self.adapter_url,
                f.kind.describe(),
                f.budget_note(),
                f.detail
            ))
        })
    }

    /// Submit a scan request and return the adapter-assigned scan id.
    async fn submit_scan(&self, body: &serde_json::Value) -> Result<String> {
        let url = format!("{}/api/v1/scan", self.adapter_url);
        let resp = self.http.post(&url).json(body).send().await.map_err(|e| {
            // #5994: the adapter went away between the readiness gate and the
            // submit; a queued scan retries.
            crate::services::scan_queue::note_engine_unavailable();
            AppError::BadGateway(format!("Scanner adapter scan request failed: {}", e))
        })?;

        let status = resp.status();
        // Harbor returns 202 Accepted; tolerate any 2xx with a parseable id.
        if !status.is_success() {
            let text = crate::services::scanner_adapter_client::adapter_error_text(resp).await;
            return Err(AppError::BadGateway(format!(
                "Scanner adapter returned {} on scan submit: {}",
                status, text
            )));
        }

        let parsed: HarborScanResponse = resp.json().await.map_err(|e| {
            AppError::BadGateway(format!(
                "Failed to parse scanner adapter scan response: {}",
                e
            ))
        })?;
        // An empty/whitespace id would produce a bogus `/scan//report` poll URL
        // that can never resolve; reject it up front (fail-closed) rather than
        // polling a nonsensical endpoint until the budget is exhausted.
        if parsed.id.trim().is_empty() {
            return Err(AppError::BadGateway(
                "Scanner adapter returned an empty scan id on submit".to_string(),
            ));
        }
        Ok(parsed.id)
    }

    /// Poll `GET /api/v1/scan/{id}/report` until the report is ready or the
    /// poll budget is exhausted. Honors a `Refresh-After` header when present.
    ///
    /// Fail-closed: a never-ready report, a non-2xx terminal status, or a
    /// transport error that outlasts the restart grace all return
    /// `Err(AppError::BadGateway)` — never an empty report. A 404 (unknown id) or a trivy cache-lock failure is marked
    /// resubmittable (#5657, [`AdapterResubmit`]); `run_image_scan` decides.
    async fn poll_report(
        &self,
        scan_id: &str,
    ) -> std::result::Result<HarborScanReport, AdapterAttemptError> {
        let url = format!("{}/api/v1/scan/{}/report", self.adapter_url, scan_id);
        let mut clock =
            AdapterPollClock::new("Scanner adapter image scan", Self::REPORT_POLL_BUDGET);

        loop {
            let sent = self
                .poll_http
                .get(&url)
                .header(
                    reqwest::header::ACCEPT,
                    "application/vnd.security.vulnerability.report; version=1.1",
                )
                .send()
                .await;
            // #5657: an adapter being replaced is unreachable (or its Service
            // answers 502/503/504) for a moment; keep polling through a
            // bounded grace so its successor can answer 404 and the scan be
            // resubmitted, rather than failing on the gap.
            let resp = match sent {
                Ok(resp) if !adapter_status_is_unreachable(resp.status()) => resp,
                outcome => {
                    let detail = match outcome {
                        Ok(resp) => {
                            format!("Scanner adapter returned {} fetching report", resp.status())
                        }
                        Err(e) => format!("Scanner adapter report request failed: {}", e),
                    };
                    match clock.unreachable(scan_id, &detail) {
                        Some(wait) => {
                            tokio::time::sleep(wait).await;
                            continue;
                        }
                        None => {
                            // #5994: unreachable past the grace; a queued
                            // scan retries.
                            crate::services::scan_queue::note_engine_unavailable();
                            return Err(AppError::BadGateway(detail).into());
                        }
                    }
                }
            };

            let status = resp.status();

            if status.is_success() {
                return resp.json::<HarborScanReport>().await.map_err(|e| {
                    AppError::BadGateway(format!("Failed to parse scanner adapter report: {}", e))
                        .into()
                });
            }

            // "Not ready yet": Harbor (and our in-house adapter #2092) signal
            // this with a 302 Found and a `Refresh-After` header. Everything
            // else — including a 404 — is terminal: #2092 returns 404 for a
            // genuinely unknown/expired scan id, so treating it as pending would
            // poll fruitlessly until the ~280s budget is exhausted, tying up a
            // scan worker for ~5 minutes. Stop polling at once (still
            // fail-closed: an Err, never an Ok-with-0-findings); the caller
            // resubmits once or twice when the id was lost (#5657).
            let pending = status == reqwest::StatusCode::FOUND;
            if !pending {
                let too_large = adapter_reports_too_large(status, resp.headers());
                let text = crate::services::scanner_adapter_client::adapter_error_text(resp).await;
                if too_large {
                    // #5909: the adapter refused the image before running
                    // trivy because it is over SCANNER_MAX_IMAGE_BYTES. Still
                    // an Err (no report, the scan is recorded `failed`), but
                    // with the adapter's own "not scanned: image too large"
                    // reason instead of a gateway error, and never
                    // resubmitted.
                    return Err(AppError::UnprocessableEntity(text.trim().to_string()).into());
                }
                return Err(AdapterAttemptError {
                    resubmit: AdapterResubmit::classify(status, &text),
                    error: AppError::BadGateway(format!(
                        "Scanner adapter returned {} fetching report: {}",
                        status, text
                    )),
                });
            }

            // Time the adapter reports the job `Queued` (1.7.0+) is not
            // charged to the budget (#5657).
            match clock.pending(scan_id, resp.headers(), Self::REPORT_POLL_INTERVAL) {
                Some(wait) => tokio::time::sleep(wait).await,
                None => {
                    return Err(AppError::BadGateway(format!(
                        "Scanner adapter report for {} not ready within {}s budget",
                        scan_id,
                        Self::REPORT_POLL_BUDGET.as_secs()
                    ))
                    .into())
                }
            }
        }
    }

    /// Submit a scan, poll for the report, and convert it. Shared by the
    /// legacy `scan` (bare repository) and the repository-aware `scan_target`.
    async fn run_image_scan(
        &self,
        artifact: &AdapterScanArtifact,
        mime_type: &str,
        repo_key: Option<&str>,
    ) -> Result<ScanOutput> {
        let registry_url = self.registry_url().await;
        // Mint a per-repository scoped pull token only when we know which repo
        // is being scanned (the repository-aware `scan_target` path). The
        // legacy keyless `scan` path pulls anonymously as before.
        let authorization = repo_key.and_then(|k| self.registry_authorization(k));
        let body =
            Self::build_scan_request(&registry_url, authorization.as_deref(), artifact, mime_type);

        let reference_label = format!("{}@{}", artifact.repository, artifact.digest);
        info!("Starting adapter image scan for {}", reference_label);

        // Readiness gate, submit, poll -- repeated with the same request when
        // the adapter lost the job (replaced pod) or trivy's cache lock failed
        // it (#5657). The gate runs first each time so a down adapter fails
        // the scan with a clear BadGateway rather than mid-stream.
        let (this, body) = (self, &body);
        let report = with_adapter_resubmits("Scanner adapter image scan", move || async move {
            this.check_adapter_health().await?;
            let scan_id = this.submit_scan(body).await?;
            this.poll_report(&scan_id).await
        })
        .await?;

        // Cache the adapter-reported scanner version for `version()` — the
        // in-image trivy --version probe is gone (#2059).
        if let Some(scanner) = report.scanner.as_ref() {
            if let Some(ver) = scanner.version.as_ref().filter(|v| !v.is_empty()) {
                let normalized = if ver.starts_with("trivy-") {
                    ver.clone()
                } else {
                    format!("trivy-{}", ver)
                };
                if let Ok(mut guard) = self.last_scanner_version.lock() {
                    *guard = Some(normalized);
                }
            }
        }

        // Source label is intentionally "trivy" (not "trivy-image") to
        // preserve back-compat with dashboards / filters that group findings
        // by `source = 'trivy'`.
        let trivy_report = harbor_report_to_trivy(&report, &reference_label);
        let mut output = ScanOutput::from_trivy_report(&trivy_report, "trivy");
        // #3014: the DB this very report was graded against, carried with the
        // findings rather than through a shared last-scan slot.
        output.vuln_db = crate::services::scanner_service::AdapterVulnDb::lenient(
            report.vulnerability_db.as_ref(),
        );

        info!(
            "Adapter image scan complete for {}: {} vulnerabilities",
            reference_label,
            output.findings.len()
        );

        Ok(output)
    }

    /// Convert Trivy vulnerabilities into RawFinding rows. Thin wrapper around
    /// the shared [`convert_trivy_findings`] helper so the existing tests can
    /// call `ImageScanner::convert_findings(report)` as before.
    #[cfg(test)]
    pub(crate) fn convert_findings(report: &TrivyReport) -> Vec<RawFinding> {
        convert_trivy_findings(report, "trivy")
    }
}

#[async_trait]
impl Scanner for ImageScanner {
    fn name(&self) -> &str {
        "container-image"
    }

    fn scan_type(&self) -> &str {
        "image"
    }

    /// Surface the container-image content-type check through the trait so the
    /// orchestrator can gate on it without creating a `scan_results` row for
    /// non-image artifacts (issues #961, #994).
    fn is_applicable(&self, artifact: &Artifact) -> bool {
        Self::is_container_image(artifact)
    }

    /// an OCI manifest artifact passes `target_is_oci_manifest` purely on its
    /// manifest mediaType, which is byte-identical between a real image and a
    /// Helm chart / cosign signature / SBOM / WASM module. When the
    /// orchestrator supplies the manifest body, additionally require that the
    /// body classify as a real container image (container config + non-
    /// signature layers, or an image index). Bodyless callers (tests, legacy)
    /// keep the path-only decision (#1971).
    fn is_applicable_for_target(&self, target: &ScanTarget<'_>) -> bool {
        crate::services::scanner_service::target_is_oci_manifest(target)
            && crate::services::scanner_service::oci_target_is_scannable_image(target)
    }

    /// Scanner version reported by the adapter on the last successful scan
    /// (e.g. `trivy-0.71.2`). `None` until a scan has run, because the
    /// in-image `trivy --version` probe was removed with the CLI (#2059).
    async fn version(&self) -> Option<String> {
        self.last_scanner_version
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    async fn scan(
        &self,
        artifact: &Artifact,
        _metadata: Option<&ArtifactMetadata>,
        content: &Bytes,
    ) -> Result<ScanOutput> {
        debug_assert!(
            Self::is_container_image(artifact),
            "ImageScanner::scan called on a non-container artifact; the orchestrator must gate on is_applicable first"
        );

        // Legacy keyless path retained for the trait contract / direct
        // callers. A malformed path is a real error, not "not applicable":
        // surface it so the operator sees a failed scan rather than a silent
        // completed-with-zero-findings row (#994).
        let target = match build_adapter_scan_artifact(artifact, None, content) {
            Some(t) => t,
            None => {
                return Err(AppError::Internal(format!(
                    "Could not extract image reference from artifact path: {}",
                    artifact.path
                )));
            }
        };
        let mime = Self::manifest_mime_type(&artifact.content_type);
        // Legacy keyless path: no owning repository key, so pull anonymously.
        self.run_image_scan(&target, &mime, None).await
    }

    /// Repository-aware scan hook used by the orchestrator. Prepends the owning
    /// repository key so the adapter pulls Artifact Keeper's own stored
    /// artifact rather than a same-named public image (mirrors
    /// `GrypeScanner::scan_target`).
    async fn scan_target(
        &self,
        target: &ScanTarget<'_>,
        _metadata: Option<&ArtifactMetadata>,
        content: &Bytes,
    ) -> Result<ScanOutput> {
        debug_assert!(
            Self::is_container_image(target.artifact),
            "ImageScanner::scan_target called on a non-container artifact; the orchestrator must gate on is_applicable first"
        );
        let scan_target =
            build_adapter_scan_artifact(target.artifact, Some(target.repository_key), content)
                .ok_or_else(|| {
                    AppError::Internal(format!(
                        "Could not extract image reference from artifact path: {}",
                        target.artifact.path
                    ))
                })?;
        let mime = Self::manifest_mime_type(&target.artifact.content_type);
        // Repository-aware path: mint a pull token scoped to this repository.
        self.run_image_scan(&scan_target, &mime, Some(target.repository_key))
            .await
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::security::Severity;

    /// Build an Artifact fixture for scanner tests. Most fields are not
    /// load-bearing for the scanner — the scanner only branches on `path` and
    /// `content_type` — so we collapse the boilerplate here.
    fn make_test_artifact(path: &str, content_type: &str) -> Artifact {
        Artifact {
            id: uuid::Uuid::new_v4(),
            repository_id: uuid::Uuid::new_v4(),
            path: path.to_string(),
            name: "test".to_string(),
            version: None,
            size_bytes: 1000,
            checksum_sha256: "abc123".to_string(),
            checksum_md5: None,
            checksum_sha1: None,
            content_type: content_type.to_string(),
            storage_key: "test".to_string(),
            is_deleted: false,
            uploaded_by: None,
            quarantine_status: None,
            quarantine_until: None,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    use crate::services::scanner_service::test_helpers::{make_scanner_auth, make_scanner_user};

    #[test]
    fn test_registry_authorization_none_without_minter() {
        // Default (anonymous) wiring: no token minter -> no Authorization,
        // preserving the public-only pull behavior.
        let scanner = ImageScanner::new("http://trivy:8090".to_string());
        assert!(scanner.registry_authorization("docker-private-a").is_none());
    }

    #[tokio::test]
    async fn test_registry_authorization_mints_repo_scoped_bearer() {
        let auth = make_scanner_auth();
        let scanner = ImageScanner::new("http://trivy:8090".to_string()).with_token_minter(
            auth.clone(),
            make_scanner_user(),
            300,
        );

        let header = scanner
            .registry_authorization("docker-private-a")
            .expect("minter wired -> Authorization present");
        let token = header
            .strip_prefix("Bearer ")
            .expect("registry.authorization must be a Bearer credential");

        // The minted token must be pinned to exactly the scanned repository so
        // the OCI pull gate (enforce_scan_pull_scope) admits this repo only.
        let claims = auth
            .scan_token_claims(token)
            .expect("minted token must be a scan token");
        assert_eq!(claims.scan_pull_repo.as_deref(), Some("docker-private-a"));
        assert!(!claims.is_admin);
    }

    #[test]
    fn test_is_container_image() {
        let mut artifact = make_test_artifact(
            "v2/myapp/manifests/latest",
            "application/vnd.oci.image.manifest.v1+json",
        );
        assert!(ImageScanner::is_container_image(&artifact));

        artifact.content_type = "application/json".to_string();
        artifact.path = "some/other/path".to_string();
        assert!(!ImageScanner::is_container_image(&artifact));
    }

    // -----------------------------------------------------------------------
    // build_adapter_scan_artifact: name and digest (pure fn)
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_adapter_artifact_name_and_repository_key() {
        let a = make_test_artifact("v2/library/nginx/manifests/latest", "");
        for (key, wanted) in [
            (None, "library/nginx"),
            (Some("docker-local"), "docker-local/library/nginx"),
        ] {
            let built = build_adapter_scan_artifact(&a, key, &[]).expect("valid OCI manifest path");
            assert_eq!(built.repository, wanted);
        }
        let a = make_test_artifact("some/random/path", "");
        assert_eq!(build_adapter_scan_artifact(&a, Some("k"), &[]), None);
    }

    /// What the adapter is asked to scan: the digest of the stored bytes,
    /// whatever the path names, or an index's child. Never a tag, which could
    /// move before the adapter pulls it.
    #[tokio::test]
    async fn the_adapter_is_asked_for_the_stored_bytes_and_not_for_the_path() {
        let own = "a".repeat(64);
        let other = format!("sha256:{}", "b".repeat(64));
        let child = format!("sha256:{}", "c".repeat(64));
        let image = r#"{"schemaVersion":2,"config":{"digest":"sha256:cfg"},"layers":[]}"#;
        let index = format!(
            r#"{{"schemaVersion":2,"manifests":[{{"digest":"{child}",
                "platform":{{"os":"linux","architecture":"amd64"}}}}]}}"#
        );
        for (case, reference, body, wanted) in [
            (
                "another digest",
                other.as_str(),
                image,
                format!("sha256:{own}"),
            ),
            ("a tag", "1.0", image, format!("sha256:{own}")),
            ("an index", "1.0", index.as_str(), child.clone()),
        ] {
            let server = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::path("/probe/ready"))
                .respond_with(wiremock::ResponseTemplate::new(200))
                .mount(&server)
                .await;
            // The adapter cannot pull the digest.
            wiremock::Mock::given(wiremock::matchers::path("/api/v1/scan"))
                .respond_with(wiremock::ResponseTemplate::new(400))
                .mount(&server)
                .await;
            let mut artifact = make_test_artifact(
                &format!("v2/app/manifests/{reference}"),
                "application/vnd.oci.image.manifest.v1+json",
            );
            artifact.checksum_sha256 = own.clone();
            let target = ScanTarget {
                artifact: &artifact,
                repository_key: "docker-local",
                repository_type: "local",
                db: None,
                storage: None,
                manifest_body: Some(body.as_bytes()),
                expected_component: None,
                require_nonempty_catalog: false,
                repository_format: Some("docker"),
            };
            let result = ImageScanner::new(server.uri())
                .scan_target(&target, None, &Bytes::copy_from_slice(body.as_bytes()))
                .await;
            let sent: Vec<serde_json::Value> = server
                .received_requests()
                .await
                .expect("recorded requests")
                .iter()
                .filter(|r| r.url.path() == "/api/v1/scan")
                .map(|r| r.body_json().expect("a JSON body"))
                .collect();
            assert!(!sent.is_empty(), "{case}: nothing was submitted");
            for body in &sent {
                assert_eq!(body["artifact"]["repository"], "docker-local/app", "{case}");
                assert_eq!(body["artifact"]["digest"], wanted.as_str(), "{case}");
                assert!(body["artifact"].get("tag").is_none(), "{case}");
            }
            assert!(result.is_err(), "{case}: an unknown digest fails the scan");
        }
    }

    // -----------------------------------------------------------------------
    // Harbor report -> TrivyReport mapping (pure fn)
    // -----------------------------------------------------------------------

    #[test]
    fn test_harbor_report_to_trivy_maps_fields_and_severity() {
        let report = HarborScanReport {
            scanner: Some(HarborScanner {
                name: Some("Trivy".to_string()),
                version: Some("0.71.2".to_string()),
            }),
            vulnerabilities: vec![
                HarborVulnerability {
                    id: "CVE-2021-36159".to_string(),
                    package: "apk-tools".to_string(),
                    version: "2.12.5-r1".to_string(),
                    fix_version: Some("2.12.6-r0".to_string()),
                    severity: "Critical".to_string(),
                    description: Some("heap overflow".to_string()),
                    links: Some(vec!["https://avd.aquasec.com/x".to_string()]),
                },
                HarborVulnerability {
                    id: "CVE-2026-0002".to_string(),
                    package: "zlib".to_string(),
                    version: "1.0".to_string(),
                    fix_version: None,
                    severity: "Negligible".to_string(),
                    description: None,
                    links: None,
                },
                HarborVulnerability {
                    id: "CVE-2026-0003".to_string(),
                    package: "musl".to_string(),
                    version: "1.0".to_string(),
                    fix_version: None,
                    severity: "Unknown".to_string(),
                    description: None,
                    links: None,
                },
            ],
            vulnerability_db: None,
        };

        let findings = ImageScanner::convert_findings(&harbor_report_to_trivy(&report, "img:tag"));
        assert_eq!(findings.len(), 3);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].cve_id, Some("CVE-2021-36159".to_string()));
        assert_eq!(findings[0].source, Some("trivy".to_string()));
        assert_eq!(findings[0].fixed_version, Some("2.12.6-r0".to_string()));
        // Negligible -> Low
        assert_eq!(findings[1].severity, Severity::Low);
        // Unknown is ungraded -> fails closed at High (#3306)
        assert_eq!(findings[2].severity, Severity::High);
        // No title -> synthesized "<id> in <pkg>"
        assert!(findings[2].title.contains("CVE-2026-0003"));
    }

    #[test]
    fn test_normalize_harbor_severity() {
        assert_eq!(normalize_harbor_severity("Negligible"), "Low");
        assert_eq!(normalize_harbor_severity("Critical"), "Critical");
        assert_eq!(normalize_harbor_severity("Unknown"), "Unknown");
        assert_eq!(normalize_harbor_severity(""), "Unknown");
    }

    // -----------------------------------------------------------------------
    // Retained TrivyReport conversion tests (shape still used by fs/incus)
    // -----------------------------------------------------------------------

    #[test]
    fn test_convert_findings() {
        let report = TrivyReport {
            results: vec![TrivyResult {
                target: "alpine:3.14 (alpine 3.14.2)".to_string(),
                class: "os-pkgs".to_string(),
                result_type: "alpine".to_string(),
                vulnerabilities: Some(vec![TrivyVulnerability {
                    vulnerability_id: "CVE-2021-36159".to_string(),
                    pkg_name: "apk-tools".to_string(),
                    installed_version: "2.12.5-r1".to_string(),
                    fixed_version: Some("2.12.6-r0".to_string()),
                    severity: "CRITICAL".to_string(),
                    title: Some("apk-tools: heap overflow in libfetch".to_string()),
                    description: Some("A vulnerability was found in apk-tools".to_string()),
                    primary_url: Some("https://avd.aquasec.com/nvd/cve-2021-36159".to_string()),
                }]),
                packages: None,
            }],
        };

        let findings = ImageScanner::convert_findings(&report);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].source, Some("trivy".to_string()));
    }

    #[test]
    fn test_convert_findings_empty() {
        let report = TrivyReport {
            results: vec![TrivyResult {
                target: "alpine:3.18".to_string(),
                class: "os-pkgs".to_string(),
                result_type: "alpine".to_string(),
                vulnerabilities: None,
                packages: None,
            }],
        };
        assert_eq!(ImageScanner::convert_findings(&report).len(), 0);
    }

    /// a Helm-OCI chart has the image manifest mediaType (so
    /// `is_container_image` is true) but a Helm config mediaType. With the
    /// manifest body threaded through `ScanTarget`, ImageScanner must classify
    /// it not-applicable so Trivy never produces a false clean scan.
    #[test]
    fn test_is_applicable_for_target_rejects_helm_oci_chart() {
        use crate::services::scanner_service::Scanner;
        let scanner = ImageScanner::new("http://trivy:8080".to_string());
        let artifact = make_test_artifact(
            "v2/demochart/manifests/0.1.0",
            "application/vnd.oci.image.manifest.v1+json",
        );
        let helm_body: &[u8] = br#"{"schemaVersion":2,
          "config":{"mediaType":"application/vnd.cncf.helm.config.v1+json","digest":"sha256:cfg","size":7},
          "layers":[{"mediaType":"application/vnd.cncf.helm.chart.content.v1.tar+gzip","digest":"sha256:l1","size":9}]}"#;
        let target = ScanTarget {
            artifact: &artifact,
            repository_key: "helm-local",
            repository_type: "local",
            db: None,
            storage: None,
            manifest_body: Some(helm_body),
            expected_component: None,
            require_nonempty_catalog: false,
            repository_format: None,
        };
        assert!(!scanner.is_applicable_for_target(&target));
    }

    /// a real OCI image with a container config stays applicable.
    #[test]
    fn test_is_applicable_for_target_accepts_real_oci_image() {
        use crate::services::scanner_service::Scanner;
        let scanner = ImageScanner::new("http://trivy:8080".to_string());
        let artifact = make_test_artifact(
            "v2/library/nginx/manifests/latest",
            "application/vnd.oci.image.manifest.v1+json",
        );
        let image_body: &[u8] = br#"{"schemaVersion":2,
          "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:cfg","size":7},
          "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:l1","size":9}]}"#;
        let target = ScanTarget {
            artifact: &artifact,
            repository_key: "docker-local",
            repository_type: "local",
            db: None,
            storage: None,
            manifest_body: Some(image_body),
            expected_component: None,
            require_nonempty_catalog: false,
            repository_format: None,
        };
        assert!(scanner.is_applicable_for_target(&target));
    }

    /// Regression guard: a bodyless target (legacy/path-only) keeps the
    /// existing applicable decision so #1971 fail-open is preserved.
    #[test]
    fn test_is_applicable_for_target_bodyless_stays_applicable() {
        use crate::services::scanner_service::Scanner;
        let scanner = ImageScanner::new("http://trivy:8080".to_string());
        let artifact = make_test_artifact(
            "v2/library/nginx/manifests/latest",
            "application/vnd.oci.image.manifest.v1+json",
        );
        let target = ScanTarget {
            artifact: &artifact,
            repository_key: "docker-local",
            repository_type: "local",
            db: None,
            storage: None,
            manifest_body: None,
            expected_component: None,
            require_nonempty_catalog: false,
            repository_format: None,
        };
        assert!(scanner.is_applicable_for_target(&target));
    }

    #[test]
    fn test_trivy_report_deserialization() {
        let json = r#"{
            "Results": [{
                "Target": "alpine:3.14",
                "Class": "os-pkgs",
                "Type": "alpine",
                "Vulnerabilities": [{
                    "VulnerabilityID": "CVE-2021-36159",
                    "PkgName": "apk-tools",
                    "InstalledVersion": "2.12.5-r1",
                    "FixedVersion": "2.12.6-r0",
                    "Severity": "CRITICAL",
                    "Title": "heap overflow",
                    "Description": "A vulnerability",
                    "PrimaryURL": "https://example.com"
                }]
            }]
        }"#;
        let report: TrivyReport = serde_json::from_str(json).unwrap();
        assert_eq!(report.results.len(), 1);
        assert_eq!(report.results[0].vulnerabilities.as_ref().unwrap().len(), 1);
    }

    #[test]
    fn test_is_applicable_rejects_non_container_artifact() {
        use crate::services::scanner_service::Scanner;
        let scanner = ImageScanner::new("http://127.0.0.1:1".to_string());
        let artifact = make_test_artifact("pypi/pkg/1.0.0/pkg-1.0.0.tar.gz", "application/gzip");
        assert!(
            !Scanner::is_applicable(&scanner, &artifact),
            "ImageScanner must yield to a filesystem scanner for non-container artifacts (#961, #994)"
        );
    }

    // -----------------------------------------------------------------------
    // Adapter scan flow tests (the #2088 regression surface)
    // -----------------------------------------------------------------------

    /// REPLACES the #2059 `test_scan_with_trivy_http_fallback_parses_report`
    /// wiremock test.
    ///
    /// BLIND SPOT of the removed test: it mocked the trivy-server Twirp
    /// `/twirp/.../Scan` endpoint and asserted only that a hand-fed report
    /// PARSED. It never checked that the call actually scans the image — and in
    /// production the Twirp `Scan` endpoint, invoked with only `{"target":...}`,
    /// returns an EMPTY result (it requires the client to walk + PutBlob every
    /// layer first). That empty result was mapped to "completed, 0 findings": a
    /// false-clean (#2088). The tests below assert the two properties that
    /// actually matter: a real report yields NON-EMPTY findings, and EVERY
    /// adapter error path FAILS the scan (never Ok-empty).
    /// A standard OCI image artifact fixture for the adapter flow tests.
    fn oci_image_artifact() -> Artifact {
        make_test_artifact(
            "v2/myapp/manifests/latest",
            "application/vnd.oci.image.manifest.v1+json",
        )
    }

    /// Mount the readiness gate (200) and scan-submit (202 {id}) mocks shared
    /// by every adapter-flow test, so each test only declares its own
    /// report-endpoint behavior. Extracted to keep the tests DRY (jscpd).
    #[cfg(test)]
    async fn mount_ready_and_submit(server: &wiremock::MockServer, scan_id: &str) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        Mock::given(method("GET"))
            .and(path("/probe/ready"))
            .respond_with(ResponseTemplate::new(200))
            .mount(server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v1/scan"))
            .respond_with(
                ResponseTemplate::new(202).set_body_json(serde_json::json!({ "id": scan_id })),
            )
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn test_adapter_scan_returns_findings() {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        mount_ready_and_submit(&server, "scan-abc").await;
        let report = serde_json::json!({
            "scanner": {"name": "Trivy", "version": "0.71.2"},
            "vulnerabilities": [{
                "id": "CVE-2026-0001",
                "package": "openssl",
                "version": "3.1.0",
                "fix_version": "3.1.1",
                "severity": "High",
                "description": "test vuln",
                "links": ["https://example.test/cve"]
            }]
        });
        Mock::given(method("GET"))
            .and(path_regex(r"^/api/v1/scan/.+/report$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(report))
            .mount(&server)
            .await;

        let scanner = ImageScanner::new(server.uri());
        let out = scanner
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect("adapter scan should complete");

        assert_eq!(out.findings.len(), 1, "real report must yield findings");
        assert_eq!(out.findings[0].cve_id, Some("CVE-2026-0001".to_string()));
        assert_eq!(out.findings[0].severity, Severity::High);
        assert_eq!(out.findings[0].source, Some("trivy".to_string()));
        assert_eq!(scanner.version().await, Some("trivy-0.71.2".to_string()));
        // An adapter that reports no DB metadata yields no provenance.
        assert_eq!(out.vuln_db, None);
    }

    /// #3014: the Harbor report's `vulnerability_db` extension reaches the
    /// scan output, and a malformed one is ignored rather than failing the
    /// scan.
    #[tokio::test]
    async fn test_adapter_scan_carries_vulnerability_db() {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        for (db, want) in [
            (
                serde_json::json!({"version": 2, "updated_at": "2026-10-04T19:39:34Z"}),
                Some("trivy-db-v2"),
            ),
            (serde_json::json!({"version": "2"}), None),
            (serde_json::json!("not an object"), None),
        ] {
            let server = MockServer::start().await;
            mount_ready_and_submit(&server, "scan-db").await;
            let report = serde_json::json!({
                "scanner": {"name": "Trivy", "version": "0.71.2"},
                "vulnerabilities": [],
                "vulnerability_db": db,
            });
            Mock::given(method("GET"))
                .and(path_regex(r"^/api/v1/scan/.+/report$"))
                .respond_with(ResponseTemplate::new(200).set_body_json(report))
                .mount(&server)
                .await;

            let out = ImageScanner::new(server.uri())
                .scan(&oci_image_artifact(), None, &Bytes::new())
                .await
                .expect("a malformed vulnerability_db must not fail the scan");
            assert_eq!(out.vuln_db.map(|p| p.version).as_deref(), want);
        }
    }

    /// Mirror of #888 `test_scan_fails_when_trivy_unreachable`: an unreachable
    /// adapter must fail the scan, never silently complete with zero findings.
    #[tokio::test]
    async fn test_adapter_unreachable_fails_scan() {
        let scanner = ImageScanner::new("http://127.0.0.1:1".to_string());
        let result = scanner
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await;
        assert!(
            result.is_err(),
            "scan() must Err when the adapter is unreachable, not Ok(empty)"
        );
        assert!(matches!(result.unwrap_err(), AppError::BadGateway(_)));
    }

    /// #5994: an unreachable adapter reports the engine unavailable, so a
    /// queued scan retries instead of completing with a `failed` row. A
    #[tokio::test]
    async fn test_adapter_unreachable_reports_the_engine_unavailable() {
        let scanner = ImageScanner::new("http://127.0.0.1:1".to_string());
        let (result, unavailable) = crate::services::scan_queue::tracking_engine_unavailable(
            scanner.scan(&oci_image_artifact(), None, &Bytes::new()),
        )
        .await;
        assert!(matches!(result, Err(AppError::BadGateway(_))));
        assert!(
            unavailable,
            "an unreachable adapter is a transient engine failure"
        );
    }

    /// Mount an adapter whose `/probe/ready` answers 503 `not_ready_for`
    /// times before it turns ready, plus a submit and an empty report.
    async fn mount_slow_starting_adapter(server: &wiremock::MockServer, not_ready_for: u64) {
        use wiremock::matchers::{method, path, path_regex};
        use wiremock::{Mock, ResponseTemplate};

        Mock::given(method("GET"))
            .and(path("/probe/ready"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(not_ready_for)
            .mount(server)
            .await;
        mount_ready_and_submit(server, "scan-slow").await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/api/v1/scan/.+/report$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "scanner": {"name": "Trivy", "version": "0.71.2"},
                "vulnerabilities": []
            })))
            .mount(server)
            .await;
    }

    /// #5945: an adapter that is still starting when the scan arrives is
    /// waited for within the readiness budget, and the scan completes.
    #[tokio::test]
    async fn test_adapter_scan_waits_for_slow_start_within_budget() {
        let server = wiremock::MockServer::start().await;
        // Two 503s: 0.5 s + 1 s of backoff before the third probe succeeds.
        mount_slow_starting_adapter(&server, 2).await;
        let out = ImageScanner::new(server.uri())
            .with_ready_wait(AdapterReadyWait::Budget(std::time::Duration::from_secs(10)))
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect("a slow start inside the budget must not fail the scan");
        assert!(out.findings.is_empty());
    }

    /// #5945: the same slow start with a budget shorter than it fails the
    /// scan closed, and the error says the adapter answered but was not
    /// ready (not that it was unreachable).
    #[tokio::test]
    async fn test_adapter_scan_fails_closed_when_start_outlasts_budget() {
        let server = wiremock::MockServer::start().await;
        mount_slow_starting_adapter(&server, 100).await;
        let started = std::time::Instant::now();
        let err = ImageScanner::new(server.uri())
            .with_ready_wait(AdapterReadyWait::Budget(std::time::Duration::from_secs(1)))
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect_err("an adapter not ready within the budget must fail the scan");
        let elapsed = started.elapsed();
        match err {
            AppError::BadGateway(msg) => {
                assert!(msg.contains("is not ready after waiting 1s"), "{msg}");
                assert!(!msg.contains("unreachable"), "{msg}");
            }
            other => panic!("expected BadGateway, got {other:?}"),
        }
        assert!(
            elapsed >= std::time::Duration::from_millis(950),
            "gave up before the budget: {elapsed:?}"
        );
        // Resubmits run the gate again only for lost jobs, never for this.
        assert!(
            elapsed < std::time::Duration::from_secs(4),
            "gave up long after the budget: {elapsed:?}"
        );
    }

    /// #5945 compatibility: with `SCANNER_ADAPTER_READY_TIMEOUT_SECS` unset
    /// the gate makes the same three probes and fails with the same text.
    #[tokio::test]
    async fn test_adapter_fixed_gate_unchanged() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/probe/ready"))
            .respond_with(ResponseTemplate::new(503))
            .expect(3)
            .mount(&server)
            .await;
        let started = std::time::Instant::now();
        let err = ImageScanner::new(server.uri())
            .with_ready_wait(AdapterReadyWait::Fixed)
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect_err("not ready must fail closed");
        let elapsed = started.elapsed();
        match err {
            AppError::BadGateway(msg) => assert_eq!(
                msg,
                format!(
                    "Scanner adapter at {} is not ready: HTTP 503 Service Unavailable",
                    server.uri()
                )
            ),
            other => panic!("expected BadGateway, got {other:?}"),
        }
        // Two 500 ms pauses between three quick answers.
        assert!(
            elapsed >= std::time::Duration::from_millis(950),
            "{elapsed:?}"
        );
        assert!(elapsed < std::time::Duration::from_secs(4), "{elapsed:?}");
    }

    /// #5945: an adapter nobody answers for is reported as unreachable.
    #[tokio::test]
    async fn test_adapter_unreachable_error_names_unreachable() {
        let err = ImageScanner::new("http://127.0.0.1:1".to_string())
            .with_ready_wait(AdapterReadyWait::Budget(std::time::Duration::from_secs(1)))
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect_err("an unreachable adapter must fail the scan");
        match err {
            AppError::BadGateway(msg) => {
                assert!(msg.contains("is unreachable after waiting 1s"), "{msg}")
            }
            other => panic!("expected BadGateway, got {other:?}"),
        }
    }

    const ADAPTER_TOKEN_5948: &str = "tok-5948-image-0123456789";

    /// #5948: with `TRIVY_ADAPTER_TOKEN` configured, the probe, the submit
    /// and every report poll carry `Authorization: Bearer <token>`; an
    /// adapter that insists on it (mocks match only with the header) scans.
    #[tokio::test]
    async fn test_adapter_requests_carry_bearer_token() {
        use wiremock::matchers::{header, method, path, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        let bearer = format!("Bearer {ADAPTER_TOKEN_5948}");
        Mock::given(method("GET"))
            .and(path("/probe/ready"))
            .and(header("authorization", bearer.as_str()))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v1/scan"))
            .and(header("authorization", bearer.as_str()))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({"id": "s1"})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/api/v1/scan/.+/report$"))
            .and(header("authorization", bearer.as_str()))
            .respond_with(ResponseTemplate::new(302).insert_header("Refresh-After", "0"))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path_regex(r"^/api/v1/scan/.+/report$"))
            .and(header("authorization", bearer.as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "scanner": {"name": "Trivy", "version": "0.71.2"},
                "vulnerabilities": []
            })))
            .mount(&server)
            .await;

        ImageScanner::with_auth(server.uri(), AdapterAuth::bearer(ADAPTER_TOKEN_5948))
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect("an authenticated scan must complete");
        let requests = server.received_requests().await.unwrap();
        assert!(
            requests.len() >= 4,
            "probe, submit, two polls: {}",
            requests.len()
        );
        for r in &requests {
            assert_eq!(
                r.headers.get("authorization").and_then(|v| v.to_str().ok()),
                Some(bearer.as_str()),
                "{} {}",
                r.method,
                r.url
            );
        }
    }

    /// #5948: unset keeps today's behaviour, no `Authorization` header.
    #[tokio::test]
    async fn test_adapter_requests_without_token_carry_no_header() {
        let server = wiremock::MockServer::start().await;
        mount_ready_and_submit(&server, "s-open").await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path_regex(r"^/api/v1/scan/.+/report$"))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"vulnerabilities": []})),
            )
            .mount(&server)
            .await;
        ImageScanner::with_auth(server.uri(), AdapterAuth::None)
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect("scan");
        for r in server.received_requests().await.unwrap() {
            assert!(r.headers.get("authorization").is_none(), "{}", r.url);
        }
    }

    /// #5948: an adapter that refuses the token fails the scan closed, and
    /// the token appears neither in the error nor in any log line.
    #[tokio::test]
    async fn test_adapter_token_never_in_errors_or_logs() {
        use crate::api::handlers::test_db_helpers::LogCapture;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/probe/ready"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v1/scan"))
            // A proxy that reflects the credential back in its 401 body.
            .respond_with(
                ResponseTemplate::new(401)
                    .set_body_string(format!("invalid bearer token {ADAPTER_TOKEN_5948}")),
            )
            .mount(&server)
            .await;

        let logs = LogCapture::default();
        let guard = logs.install(tracing::Level::TRACE);
        let scanner =
            ImageScanner::with_auth(server.uri(), AdapterAuth::bearer(ADAPTER_TOKEN_5948));
        let err = scanner
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect_err("a refused token must fail the scan");
        drop(guard);

        let msg = err.to_string();
        assert!(msg.contains("401"), "{msg}");
        assert!(
            msg.contains(crate::services::scanner_adapter_client::ADAPTER_UNAUTHORIZED_TEXT),
            "{msg}"
        );
        assert!(
            !msg.contains(ADAPTER_TOKEN_5948),
            "token leaked into the error: {msg}"
        );
        let dbg = format!("{err:?} {:?}", scanner.adapter_auth);
        assert!(
            !dbg.contains(ADAPTER_TOKEN_5948),
            "token leaked into Debug: {dbg}"
        );
        let text = logs.text();
        assert!(
            text.contains("Starting adapter image scan"),
            "control line missing, capture saw nothing: {text}"
        );
        assert!(
            !text.contains(ADAPTER_TOKEN_5948),
            "token leaked into logs: {text}"
        );
    }

    /// #5948: a configured but unusable token (unreadable
    /// `TRIVY_ADAPTER_TOKEN_FILE`) fails the scan closed without sending an
    /// unauthenticated request.
    #[tokio::test]
    async fn test_unusable_adapter_token_fails_closed_without_request() {
        let server = wiremock::MockServer::start().await;
        mount_ready_and_submit(&server, "never").await;
        let auth = AdapterAuth::Unusable(
            "TRIVY_ADAPTER_TOKEN_FILE points at /run/secrets/x, but the file is empty".into(),
        );
        let err = ImageScanner::with_auth(server.uri(), auth)
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect_err("must fail closed");
        match err {
            AppError::BadGateway(msg) => assert!(msg.contains("TRIVY_ADAPTER_TOKEN_FILE"), "{msg}"),
            other => panic!("expected BadGateway, got {other:?}"),
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// A non-2xx submit response must fail the scan.
    #[tokio::test]
    async fn test_adapter_non_2xx_fails_scan() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/probe/ready"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v1/scan"))
            .respond_with(ResponseTemplate::new(500).set_body_string("boom"))
            .mount(&server)
            .await;

        let scanner = ImageScanner::new(server.uri());
        let result = scanner
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await;
        assert!(
            matches!(result, Err(AppError::BadGateway(_))),
            "adapter 500 must fail the scan with BadGateway, got {:?}",
            result
        );
    }

    /// A report that never becomes ready must FAIL after the bounded budget,
    /// not return Ok(empty). We trip the deadline immediately by sending a
    /// Refresh-After larger than the remaining budget on the first pending poll.
    #[tokio::test]
    async fn test_adapter_report_pending_then_timeout_fails() {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        mount_ready_and_submit(&server, "scan-pending").await;
        // Always pending, with a Refresh-After far beyond the poll budget so
        // the deadline check trips on the first poll (keeps the test fast).
        Mock::given(method("GET"))
            .and(path_regex(r"^/api/v1/scan/.+/report$"))
            .respond_with(ResponseTemplate::new(302).insert_header("Refresh-After", "100000"))
            .mount(&server)
            .await;

        let scanner = ImageScanner::new(server.uri());
        let result = scanner
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await;
        assert!(
            matches!(result, Err(AppError::BadGateway(_))),
            "a never-ready report must fail the scan (NOT Ok-empty), got {:?}",
            result
        );
    }

    /// A 404 report response is a TERMINAL error, not "pending": our in-house
    /// adapter (#2092) returns 404 for a genuinely unknown/expired scan id. It
    /// must fail the scan immediately (fail-fast) rather than polling until the
    /// ~280s budget is exhausted and tying up a worker. We wrap the call in a
    /// short timeout to prove it returns promptly rather than waiting out the
    /// poll budget.
    #[tokio::test]
    async fn test_adapter_report_404_fails_fast() {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        mount_ready_and_submit(&server, "scan-unknown").await;
        // Adapter reports 404 for an unknown id — terminal, not pending.
        Mock::given(method("GET"))
            .and(path_regex(r"^/api/v1/scan/.+/report$"))
            .respond_with(ResponseTemplate::new(404).set_body_string("unknown scan id"))
            .mount(&server)
            .await;

        let scanner = ImageScanner::new(server.uri());
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            scanner.scan(&oci_image_artifact(), None, &Bytes::new()),
        )
        .await
        .expect("404 report must fail fast, not poll out the ~280s budget");
        assert!(
            matches!(result, Err(AppError::BadGateway(_))),
            "a 404 report (unknown scan id) must fail the scan immediately, got {:?}",
            result
        );
        // #5657: a lost id is resubmitted, but only a bounded number of times.
        assert_eq!(
            count_posts(&server).await,
            crate::services::scanner_adapter_client::ADAPTER_SCAN_ATTEMPTS as usize
        );
    }

    async fn count_posts(server: &wiremock::MockServer) -> usize {
        server
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter(|r| r.method == wiremock::http::Method::POST)
            .count()
    }

    /// Mount a ready probe and a submit endpoint that hands out `ids` in
    /// order (the last one repeats), as successive adapter jobs would.
    async fn mount_ready_and_submit_sequence(server: &wiremock::MockServer, ids: &[&str]) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        Mock::given(method("GET"))
            .and(path("/probe/ready"))
            .respond_with(ResponseTemplate::new(200))
            .mount(server)
            .await;
        for (i, id) in ids.iter().enumerate() {
            let mock = Mock::given(method("POST"))
                .and(path("/api/v1/scan"))
                .respond_with(
                    ResponseTemplate::new(202).set_body_json(serde_json::json!({ "id": id })),
                );
            if i + 1 < ids.len() {
                mock.up_to_n_times(1).mount(server).await;
            } else {
                mock.mount(server).await;
            }
        }
    }

    async fn mount_report(
        server: &wiremock::MockServer,
        id: &str,
        resp: wiremock::ResponseTemplate,
    ) {
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(format!(
                "/api/v1/scan/{id}/report"
            )))
            .respond_with(resp)
            .mount(server)
            .await;
    }

    fn one_finding_report() -> serde_json::Value {
        serde_json::json!({
            "scanner": {"name": "Trivy", "version": "0.71.2"},
            "vulnerabilities": [{
                "id": "CVE-2026-0001", "package": "openssl", "version": "3.1.0",
                "fix_version": "3.1.1", "severity": "High"
            }]
        })
    }

    /// #5657: the adapter pod was replaced mid-scan, so the id it handed out
    /// is unknown to its successor (404). The scan is submitted again and
    /// completes with the new job's report instead of failing.
    #[tokio::test]
    async fn test_adapter_unknown_scan_id_after_restart_is_resubmitted() {
        use wiremock::ResponseTemplate;

        let server = wiremock::MockServer::start().await;
        mount_ready_and_submit_sequence(&server, &["before-restart", "after-restart"]).await;
        mount_report(
            &server,
            "before-restart",
            ResponseTemplate::new(404).set_body_string("unknown scan id"),
        )
        .await;
        mount_report(
            &server,
            "after-restart",
            ResponseTemplate::new(200).set_body_json(one_finding_report()),
        )
        .await;

        let out = ImageScanner::new(server.uri())
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect("a lost scan id must be resubmitted, not fail the scan");
        assert_eq!(out.findings.len(), 1);
        assert_eq!(count_posts(&server).await, 2);
    }

    /// #5657: the adapter pod is replaced mid-scan. While it is away the
    /// report poll sees 503s (no ready endpoint behind the Service); the
    /// replacement answers 404 for the old id. The poll rides out the gap and
    /// the scan is resubmitted instead of failing.
    #[tokio::test]
    async fn test_adapter_replaced_mid_scan_is_polled_through_and_resubmitted() {
        use wiremock::ResponseTemplate;

        let server = wiremock::MockServer::start().await;
        mount_ready_and_submit_sequence(&server, &["old-pod", "new-pod"]).await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/scan/old-pod/report"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(3)
            .mount(&server)
            .await;
        mount_report(
            &server,
            "old-pod",
            ResponseTemplate::new(404).set_body_string("unknown scan id"),
        )
        .await;
        mount_report(
            &server,
            "new-pod",
            ResponseTemplate::new(200).set_body_json(one_finding_report()),
        )
        .await;

        let out = ImageScanner::new(server.uri())
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect("an adapter replaced mid-scan must not fail the scan");
        assert_eq!(out.findings.len(), 1);
        assert_eq!(count_posts(&server).await, 2);
    }

    /// #5657: a job waiting in the adapter's queue (302 + `X-Scan-Status:
    /// Queued`) is polled until it runs, as one submission.
    #[tokio::test]
    async fn test_adapter_queued_job_is_waited_for() {
        use wiremock::ResponseTemplate;

        let server = wiremock::MockServer::start().await;
        mount_ready_and_submit_sequence(&server, &["queued"]).await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path("/api/v1/scan/queued/report"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("Refresh-After", "0")
                    .insert_header("X-Scan-Status", "Queued"),
            )
            .up_to_n_times(2)
            .mount(&server)
            .await;
        mount_report(
            &server,
            "queued",
            ResponseTemplate::new(200).set_body_json(one_finding_report()),
        )
        .await;

        let out = ImageScanner::new(server.uri())
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect("a queued job must be waited for");
        assert_eq!(out.findings.len(), 1);
        assert_eq!(count_posts(&server).await, 1);
    }

    /// #5657: an older adapter fails all but one of several concurrent image
    /// scans on trivy's cache lock. That failure is resubmitted after a
    /// backoff; any other failed job still fails the scan on the spot.
    #[tokio::test]
    async fn test_adapter_cache_lock_failure_is_resubmitted_other_failures_are_not() {
        use wiremock::ResponseTemplate;

        let server = wiremock::MockServer::start().await;
        mount_ready_and_submit_sequence(&server, &["locked", "retried"]).await;
        mount_report(
            &server,
            "locked",
            ResponseTemplate::new(500).set_body_string(
                "scan failed: trivy scan failed for backend:8080/app:1: exit status 1: \
                 FATAL Fatal error run error: image scan error: unable to initialize fs cache: \
                 cache may be in use by another process: timeout",
            ),
        )
        .await;
        mount_report(
            &server,
            "retried",
            ResponseTemplate::new(200).set_body_json(one_finding_report()),
        )
        .await;
        let out = ImageScanner::new(server.uri())
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect("a cache-lock failure must be resubmitted");
        assert_eq!(out.findings.len(), 1);
        assert_eq!(count_posts(&server).await, 2);

        // Control: a job that failed for any other reason is not resubmitted.
        let server = wiremock::MockServer::start().await;
        mount_ready_and_submit_sequence(&server, &["broken"]).await;
        mount_report(
            &server,
            "broken",
            ResponseTemplate::new(500).set_body_string("scan failed: FATAL failed to pull image"),
        )
        .await;
        let err = ImageScanner::new(server.uri())
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect_err("a failed job fails the scan");
        assert!(matches!(err, AppError::BadGateway(_)), "{err:?}");
        assert_eq!(count_posts(&server).await, 1);
    }

    /// #5909: an image the adapter refused as too large (422 +
    /// `X-Scan-Status: TooLarge`) fails the scan with the adapter's "not
    /// scanned: image too large" reason, not a gateway error, and is not
    /// resubmitted. A 422 without the header stays an ordinary failure.
    #[tokio::test]
    async fn test_adapter_too_large_image_is_reported_and_not_resubmitted() {
        use wiremock::ResponseTemplate;

        let reason = "not scanned: image too large: backend:8080/app:1 is 4400000000 bytes \
                      (compressed layers), over SCANNER_MAX_IMAGE_BYTES=2147483648";
        let server = wiremock::MockServer::start().await;
        mount_ready_and_submit_sequence(&server, &["big"]).await;
        mount_report(
            &server,
            "big",
            ResponseTemplate::new(422)
                .insert_header("X-Scan-Status", "TooLarge")
                .set_body_string(format!("{reason}\n")),
        )
        .await;
        let err = ImageScanner::new(server.uri())
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect_err("a refused image has no report");
        match &err {
            AppError::UnprocessableEntity(msg) => assert_eq!(msg, reason),
            other => panic!("want UnprocessableEntity, got {other:?}"),
        }
        assert!(err.to_string().contains("not scanned: image too large"));
        assert_eq!(count_posts(&server).await, 1);

        let server = wiremock::MockServer::start().await;
        mount_ready_and_submit_sequence(&server, &["odd"]).await;
        mount_report(
            &server,
            "odd",
            ResponseTemplate::new(422).set_body_string("unexpected"),
        )
        .await;
        let err = ImageScanner::new(server.uri())
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await
            .expect_err("a 422 without the header is still a failure");
        assert!(matches!(err, AppError::BadGateway(_)), "{err:?}");
    }

    /// An empty scan id from the submit endpoint must fail the scan up front:
    /// an empty id yields a bogus `/scan//report` poll URL that never resolves.
    #[tokio::test]
    async fn test_adapter_empty_scan_id_fails_scan() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/probe/ready"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v1/scan"))
            .respond_with(ResponseTemplate::new(202).set_body_json(serde_json::json!({ "id": "" })))
            .mount(&server)
            .await;

        let scanner = ImageScanner::new(server.uri());
        let result = scanner
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await;
        assert!(
            matches!(result, Err(AppError::BadGateway(_))),
            "an empty scan id must fail the scan with BadGateway, got {:?}",
            result
        );
    }

    /// `scan_target` builds the repository-qualified target. With an
    /// unreachable adapter the scan must fail (never a silent zero-finding
    /// completion, cf. #888).
    #[tokio::test]
    async fn test_scan_target_fails_when_adapter_unreachable() {
        let scanner = ImageScanner::new("http://127.0.0.1:1".to_string());
        let artifact = make_test_artifact(
            "v2/myapp/manifests/latest",
            "application/vnd.oci.image.manifest.v1+json",
        );
        let target = ScanTarget {
            artifact: &artifact,
            repository_key: "docker-local",
            repository_type: "local",
            db: None,
            storage: None,
            manifest_body: None,
            expected_component: None,
            require_nonempty_catalog: false,
            repository_format: None,
        };
        let result = scanner.scan_target(&target, None, &Bytes::new()).await;
        assert!(
            matches!(result, Err(AppError::BadGateway(_))),
            "scan_target must fail-closed when the adapter is unreachable"
        );
    }

    /// #5947: a background-band scan (a DB-update rescan) adds
    /// `priority: background` to the request; any other scan sends no
    /// `priority`, so an interactive request is byte-for-byte as before.
    #[tokio::test]
    async fn test_build_scan_request_priority_only_in_the_background_band() {
        let artifact = AdapterScanArtifact {
            repository: "docker-local/library/nginx".to_string(),
            digest: "sha256:feed".to_string(),
        };
        let build = || {
            ImageScanner::build_scan_request(
                "http://localhost:8080",
                None,
                &artifact,
                "application/vnd.oci.image.manifest.v1+json",
            )
        };
        assert!(build().get("priority").is_none(), "interactive: no field");
        let body = crate::services::scan_queue::in_background(async { build() }).await;
        assert_eq!(body["priority"], "background");
    }

    /// The Harbor scan request carries the `registry.authorization` bearer when
    /// a token minter is wired, and the repository/reference shape is correct.
    /// Proves the token is attached (private-repo pull support) and exercises
    /// the request builder. Uses a lazily-connected pool so no DB is needed.
    #[test]
    fn test_build_scan_request_shape_and_authorization() {
        let artifact = AdapterScanArtifact {
            repository: "docker-local/library/nginx".to_string(),
            digest: "sha256:feed".to_string(),
        };
        let body = ImageScanner::build_scan_request(
            "http://localhost:8080",
            Some("Bearer test-jwt"),
            &artifact,
            "application/vnd.docker.distribution.manifest.v2+json",
        );
        assert_eq!(body["registry"]["url"], "http://localhost:8080");
        assert_eq!(body["registry"]["authorization"], "Bearer test-jwt");
        assert_eq!(body["artifact"]["repository"], "docker-local/library/nginx");
        assert_eq!(body["artifact"]["digest"], "sha256:feed");
        assert!(body["artifact"].get("tag").is_none());

        let dref = AdapterScanArtifact {
            repository: "oci-prod/org/app".to_string(),
            digest: "sha256:deadbeef".to_string(),
        };
        let dbody = ImageScanner::build_scan_request(
            "http://localhost:8080",
            None,
            &dref,
            "application/vnd.oci.image.manifest.v1+json",
        );
        assert_eq!(dbody["artifact"]["digest"], "sha256:deadbeef");
        assert!(dbody["artifact"].get("tag").is_none());
        // No minter -> no authorization field.
        assert!(dbody["registry"].get("authorization").is_none());
    }

    // -----------------------------------------------------------------------
    // #3169: the registry URL handed to the adapter
    //
    // The adapter is a separate container that itself listens on :8080, so the
    // historical `http://localhost:8080` dev fallback made trivy dial the
    // adapter instead of this registry and every image scan failed with
    // "unable to find the specified image". These tests pin the URL the
    // adapter actually receives.
    // -----------------------------------------------------------------------

    /// Serializes the env-mutating registry-URL tests (process-global env).
    /// nextest runs each test in its own process, but keep `cargo test` safe
    /// within this module too.
    static REGISTRY_ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Snapshot + clear every env var `registry_url` consults; restore on drop.
    struct RegistryEnvGuard {
        saved: Vec<(&'static str, Option<String>)>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl RegistryEnvGuard {
        const VARS: [&'static str; 4] = [
            "TRIVY_ADAPTER_REGISTRY_URL",
            "AK_GRYPE_REGISTRY_HOST",
            "PEER_PUBLIC_ENDPOINT",
            "BIND_ADDRESS",
        ];

        fn new() -> Self {
            let lock = REGISTRY_ENV_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
            let saved = Self::VARS
                .iter()
                .map(|&k| {
                    let v = std::env::var(k).ok();
                    std::env::remove_var(k);
                    (k, v)
                })
                .collect();
            Self { saved, _lock: lock }
        }
    }

    impl Drop for RegistryEnvGuard {
        fn drop(&mut self) {
            for (k, v) in &self.saved {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    /// Mount a full happy-path adapter (ready + submit + report) and run a
    /// scan, returning the captured `POST /api/v1/scan` body and the scan
    /// result. The report carries one finding so the same fixture doubles as
    /// the positive control: a legitimately-addressed scan still completes.
    async fn run_scan_and_capture_request(
        scanner: &ImageScanner,
        server: &wiremock::MockServer,
    ) -> (serde_json::Value, Result<ScanOutput>) {
        use wiremock::matchers::{method, path_regex};
        use wiremock::{Mock, ResponseTemplate};

        mount_ready_and_submit(server, "scan-registry-url").await;
        let report = serde_json::json!({
            "scanner": {"name": "Trivy", "version": "0.71.2"},
            "vulnerabilities": [{
                "id": "CVE-2026-0001",
                "package": "openssl",
                "version": "3.1.0",
                "severity": "High"
            }]
        });
        Mock::given(method("GET"))
            .and(path_regex(r"^/api/v1/scan/.+/report$"))
            .respond_with(ResponseTemplate::new(200).set_body_json(report))
            .mount(server)
            .await;

        let result = scanner
            .scan(&oci_image_artifact(), None, &Bytes::new())
            .await;

        let requests = server
            .received_requests()
            .await
            .expect("wiremock request recording enabled");
        let submit = requests
            .iter()
            .find(|r| r.url.path() == "/api/v1/scan")
            .expect("scan submit request was sent");
        let body: serde_json::Value =
            serde_json::from_slice(&submit.body).expect("submit body is JSON");
        (body, result)
    }

    /// Override path: with `TRIVY_ADAPTER_REGISTRY_URL` set, the adapter must
    /// receive exactly that registry URL — never the loopback dev fallback.
    /// The same fixture proves the positive control: the scan completes with
    /// findings, so the override does not break a legitimate scan.
    ///
    /// NOT the #3169 revert-proof anchor: a new env var being read is true by
    /// construction of any new feature, and the reported configuration sets
    /// nothing at all. The anchor for #3169 itself is
    /// `test_scan_request_registry_url_substitutes_for_remote_adapter_on_the_wire`,
    /// which is the unconfigured remote-adapter case asserted on the wire.
    #[tokio::test]
    async fn test_scan_request_registry_url_honors_adapter_registry_override() {
        let _env = RegistryEnvGuard::new();
        std::env::set_var("TRIVY_ADAPTER_REGISTRY_URL", "http://ak-backend:8080");

        let server = wiremock::MockServer::start().await;
        let scanner = ImageScanner::new(server.uri());
        let (body, result) = run_scan_and_capture_request(&scanner, &server).await;

        assert_eq!(
            body["registry"]["url"], "http://ak-backend:8080",
            "the adapter must be told to pull from the configured registry URL, \
             not the loopback dev fallback (#3169)"
        );
        let out = result.expect("positive control: a correctly-addressed scan completes");
        assert_eq!(out.findings.len(), 1);
    }

    /// #6635: a filesystem upload's `X-Scan-Client` is the adapter's client
    /// key of the registry URL this backend's image scans send, so the
    /// adapter counts both against one client. Nothing configured sends none.
    #[tokio::test]
    async fn test_fs_upload_scan_client_is_the_image_scan_registry_host() {
        use crate::services::scanner_adapter_client::test_support::mount_fs_scan_success;
        use crate::services::scanner_adapter_client::ScannerAdapterFsClient;

        let _env = RegistryEnvGuard::new();
        for (var, value, image_url, want) in [
            (
                Some("TRIVY_ADAPTER_REGISTRY_URL"),
                "https://scan:pw@AK.Example:8443/",
                "https://scan:pw@AK.Example:8443",
                Some("ak.example:8443"),
            ),
            (
                Some("AK_GRYPE_REGISTRY_HOST"),
                "Registry.Internal:8080",
                "http://Registry.Internal:8080",
                Some("registry.internal:8080"),
            ),
            (None, "", "http://localhost:8080", None),
        ] {
            for k in RegistryEnvGuard::VARS {
                std::env::remove_var(k);
            }
            if let Some(var) = var {
                std::env::set_var(var, value);
            }

            let image_server = wiremock::MockServer::start().await;
            let (body, _) =
                run_scan_and_capture_request(&ImageScanner::new(image_server.uri()), &image_server)
                    .await;
            assert_eq!(body["registry"]["url"], image_url, "{var:?}");

            let fs_server = wiremock::MockServer::start().await;
            mount_fs_scan_success(&fs_server, "fs-client", serde_json::json!({"report": {}})).await;
            ScannerAdapterFsClient::new(fs_server.uri())
                .scan_workspace_tar(fs_tar())
                .await
                .expect("fs scan");
            let requests = fs_server.received_requests().await.unwrap_or_default();
            let upload = requests
                .iter()
                .find(|r| r.method == wiremock::http::Method::POST)
                .expect("an upload");
            assert_eq!(
                upload
                    .headers
                    .get("x-scan-client")
                    .and_then(|v| v.to_str().ok()),
                want,
                "{var:?}"
            );
        }
    }

    fn fs_tar() -> tempfile::NamedTempFile {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("composer.lock"), b"{}").unwrap();
        crate::services::scanner_adapter_client::tar_workspace_capped(
            dir.path(),
            &std::env::temp_dir(),
            1024 * 1024,
        )
        .unwrap()
    }

    /// Same-netns control: with nothing configured and a LOOPBACK adapter
    /// (the wiremock server), the dev fallback is still advertised unchanged —
    /// loopback is correct when the adapter shares this network namespace.
    #[tokio::test]
    async fn test_scan_request_registry_url_defaults_loopback_for_loopback_adapter() {
        let _env = RegistryEnvGuard::new();

        let server = wiremock::MockServer::start().await;
        let scanner = ImageScanner::new(server.uri());
        let (body, result) = run_scan_and_capture_request(&scanner, &server).await;

        assert_eq!(
            body["registry"]["url"], "http://localhost:8080",
            "a loopback (same-netns) adapter keeps the historical dev fallback"
        );
        assert!(result.is_ok());
    }

    /// Explicit override shapes: bare host gets `http://`, full URLs keep
    /// their scheme (incl. https) and lose only a trailing slash.
    #[tokio::test]
    async fn test_registry_url_override_shapes() {
        let _env = RegistryEnvGuard::new();
        let scanner = ImageScanner::new("http://scanner-adapter:8080".to_string());

        std::env::set_var("TRIVY_ADAPTER_REGISTRY_URL", "backend:8080");
        assert_eq!(scanner.registry_url().await, "http://backend:8080");

        std::env::set_var("TRIVY_ADAPTER_REGISTRY_URL", "https://ak.example.com/");
        assert_eq!(scanner.registry_url().await, "https://ak.example.com");
    }

    /// The explicitly-configured grype chain keeps winning exactly as before:
    /// scheme + credentials stripped, `http://` re-added. No substitution.
    #[tokio::test]
    async fn test_registry_url_grype_chain_when_configured() {
        let _env = RegistryEnvGuard::new();
        let scanner = ImageScanner::new("http://scanner-adapter:8080".to_string());

        std::env::set_var("AK_GRYPE_REGISTRY_HOST", "http://backend:8080");
        assert_eq!(scanner.registry_url().await, "http://backend:8080");
        std::env::remove_var("AK_GRYPE_REGISTRY_HOST");

        std::env::set_var("PEER_PUBLIC_ENDPOINT", "https://primary.example.com");
        assert_eq!(scanner.registry_url().await, "http://primary.example.com");
    }

    // -- #3169 derivation: expectations that do NOT come from the code under test --
    //
    // `build_adapter_registry_url` takes the routed local address and this
    // backend's port as PARAMETERS, so these assertions compare against
    // literals chosen by the test. An earlier version of this test computed
    // its expectation by calling `local_ip_toward` — the production route
    // helper — which made the assertion true by construction: a derivation
    // that picked the wrong interface produced the same value on both sides
    // and the test still passed.

    /// The substitution is exactly "the supplied address + the supplied port",
    /// asserted against string literals. TEST-NET-2 / documentation addresses
    /// (RFC 5737 §3, RFC 3849 §4) are never assigned to this machine, so no
    /// route derivation can produce these expectations by accident.
    #[test]
    fn test_build_adapter_registry_url_uses_supplied_address_verbatim() {
        assert_eq!(
            build_adapter_registry_url(
                "scanner-adapter",
                Some("198.51.100.7".parse().expect("test address parses")),
                18080,
            ),
            Some("http://198.51.100.7:18080".to_string()),
            "the advertised URL is the routed local address with this backend's port"
        );
        // IPv6 keeps its brackets, and the port still comes from the caller.
        assert_eq!(
            build_adapter_registry_url(
                "scanner-adapter",
                Some("2001:db8::5".parse().expect("test address parses")),
                9443,
            ),
            Some("http://[2001:db8::5]:9443".to_string()),
        );
    }

    /// The substitution actually replaces the adapter's own host — the whole
    /// point of #3169. Stubbed adapter hosts, stubbed routed address: what the
    /// adapter is told to pull from is neither loopback nor the adapter itself.
    #[test]
    fn test_build_adapter_registry_url_replaces_the_adapter_host() {
        for adapter_host in ["scanner-adapter", "trivy-adapter.svc", "203.0.113.9"] {
            let url = build_adapter_registry_url(
                adapter_host,
                Some("198.51.100.7".parse().expect("test address parses")),
                18080,
            )
            .expect("a remote adapter with a routable local address substitutes");
            let (host, port) = url_host_port(&url).expect("advertised URL parses");
            assert!(
                !host_is_loopback(&host),
                "advertised {} is loopback — inside the adapter's netns that is the \
                 adapter itself (#3169)",
                url
            );
            assert_ne!(
                host, adapter_host,
                "advertised {} still names the adapter, not this backend (#3169)",
                url
            );
            assert_eq!(port, 18080, "advertised port must be this backend's port");
        }
    }

    /// The `None` branches (caller keeps the historical loopback fallback),
    /// each pinned independently of the environment.
    #[test]
    fn test_build_adapter_registry_url_fallback_branches() {
        let routable: Option<std::net::IpAddr> =
            Some("198.51.100.7".parse().expect("test address parses"));

        // A loopback adapter host is treated as same-network-namespace and
        // keeps the fallback even when a routable address is available.
        for loopback_adapter in ["localhost", "LOCALHOST", "127.0.0.1", "127.1.2.3", "[::1]"] {
            assert_eq!(
                build_adapter_registry_url(loopback_adapter, routable, 18080),
                None,
                "loopback adapter host {} keeps the historical fallback",
                loopback_adapter
            );
        }

        // Remote adapter, but the route toward it is loopback / underivable.
        assert_eq!(
            build_adapter_registry_url(
                "scanner-adapter",
                Some("127.0.0.1".parse().expect("test address parses")),
                18080
            ),
            None
        );
        assert_eq!(
            build_adapter_registry_url("scanner-adapter", None, 18080),
            None
        );
    }

    /// The route derivation must depend on its DESTINATION — that dependence
    /// is what makes it "the interface facing the adapter" rather than "some
    /// interface". A derivation that ignored its target (first interface,
    /// hardcoded address, wrong socket) would answer identically for both of
    /// these destinations.
    #[tokio::test]
    async fn test_local_ip_toward_is_destination_sensitive() {
        let loopback = local_ip_toward("127.0.0.1", 9)
            .await
            .expect("a route to loopback always exists");
        assert!(
            loopback.is_loopback(),
            "the source address toward loopback must itself be loopback, got {}",
            loopback
        );

        // TEST-NET-1 (RFC 5737 §3) — routed via the default route, never local.
        let Some(remote) = local_ip_toward("192.0.2.1", 9).await else {
            eprintln!(
                "SKIP test_local_ip_toward_is_destination_sensitive: this environment has \
                 no route toward a public address, so destination-sensitivity cannot be \
                 observed here. The URL-building half is covered environment-independently \
                 by test_build_adapter_registry_url_uses_supplied_address_verbatim."
            );
            return;
        };
        assert!(
            !remote.is_loopback(),
            "the source address toward a public destination must not be loopback"
        );
        assert_ne!(
            remote, loopback,
            "the derived source address did not change with the destination"
        );
        // OS-verified, and independent of how the address was derived: the
        // kernel only lets a socket bind an address that is actually assigned
        // to a local interface (EADDRNOTAVAIL otherwise).
        std::net::UdpSocket::bind((remote, 0))
            .expect("derived address is assigned to a local interface");
    }

    /// A non-loopback address of a real local interface, derived by this test
    /// (not by the code under test) and used only to decide whether the
    /// environment can host the route-dependent tests / where to bind a
    /// remote-shaped mock adapter. `None` when there is no such route.
    fn test_owned_route_probe() -> Option<std::net::IpAddr> {
        let probe = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
        // TEST-NET-1 (RFC 5737 §3): a UDP connect is a route lookup only, no
        // packet is sent, so this never touches the network.
        probe.connect("192.0.2.1:9").ok()?;
        let ip = probe.local_addr().ok()?.ip();
        (!ip.is_loopback()).then_some(ip)
    }

    /// With nothing configured and a REMOTE (non-loopback) adapter, the
    /// backend must not advertise a loopback registry URL: inside the adapter
    /// container loopback is the adapter itself (`SCANNER_ADAPTER_ADDR=:8080`),
    /// which is exactly the #3169 failure.
    ///
    /// Asserts the properties a wrong derivation violates — the advertised
    /// host is not loopback, is not the adapter's own address, is an address
    /// the kernel confirms is assigned to a local interface, and carries this
    /// backend's `BIND_ADDRESS` port. It deliberately does NOT rebuild the
    /// expectation from `local_ip_toward`; the exact-value assertions live in
    /// `test_build_adapter_registry_url_uses_supplied_address_verbatim` (pure,
    /// literal) and in the on-the-wire test below (anchored to where the mock
    /// adapter is really bound).
    #[tokio::test]
    async fn test_registry_url_remote_adapter_substitutes_own_address() {
        let _env = RegistryEnvGuard::new();
        std::env::set_var("BIND_ADDRESS", "0.0.0.0:18080");

        if test_owned_route_probe().is_none() {
            eprintln!(
                "SKIP test_registry_url_remote_adapter_substitutes_own_address: this \
                 environment has no route toward a public address, so there is no own \
                 address to advertise. The decision itself is covered \
                 environment-independently by \
                 test_build_adapter_registry_url_uses_supplied_address_verbatim."
            );
            return;
        }

        // TEST-NET-1 (RFC 5737 §3): never loopback, never this machine.
        let scanner = ImageScanner::new("http://192.0.2.1:8080".to_string());
        let url = scanner.registry_url().await;
        let (host, port) = url_host_port(&url).expect("advertised registry URL parses");

        assert!(
            !host_is_loopback(&host),
            "advertised {} is loopback; inside the adapter container that is the adapter \
             itself and every image scan fails (#3169)",
            url
        );
        assert_ne!(
            host, "192.0.2.1",
            "advertised {} is the adapter's own address, not this backend's (#3169)",
            url
        );
        assert_eq!(
            port, 18080,
            "advertised {} must carry this backend's BIND_ADDRESS port",
            url
        );
        let bare: std::net::IpAddr = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse()
            .expect("the substituted host is an IP literal");
        std::net::UdpSocket::bind((bare, 0))
            .expect("advertised address is assigned to a local interface");
    }

    /// #3169 ON THE WIRE, in the configuration that was actually reported:
    /// nothing configured at all and a REMOTE adapter. The mock adapter is
    /// bound to a non-loopback local address, so the expected registry URL is
    /// anchored to the address the adapter is genuinely reachable at — a fact
    /// the successful scan through that listener proves — rather than to
    /// anything the derivation computes. On the pre-fix tree the submitted body
    /// carries `http://localhost:8080`, which inside a real adapter container
    /// is the adapter's own Go server.
    #[tokio::test]
    async fn test_scan_request_registry_url_substitutes_for_remote_adapter_on_the_wire() {
        let _env = RegistryEnvGuard::new();
        std::env::set_var("BIND_ADDRESS", "0.0.0.0:18080");

        let Some(bind_ip) = test_owned_route_probe() else {
            eprintln!(
                "SKIP test_scan_request_registry_url_substitutes_for_remote_adapter_on_the_wire: \
                 no non-loopback local address available to host a remote-shaped mock adapter."
            );
            return;
        };
        let listener =
            std::net::TcpListener::bind((bind_ip, 0)).expect("bind remote-shaped mock adapter");
        let server = wiremock::MockServer::builder()
            .listener(listener)
            .start()
            .await;
        // The fixture really is remote-shaped: a loopback adapter URL would
        // take the same-netns branch and prove nothing about #3169. Checked
        // with test-owned logic only, so this test compiles (and fails) against
        // the pre-fix tree, where none of the new helpers exist.
        assert!(
            !bind_ip.is_loopback() && server.uri().contains(&bind_ip.to_string()),
            "fixture must bind the mock adapter off loopback, got {}",
            server.uri()
        );

        let scanner = ImageScanner::new(server.uri());
        let (body, result) = run_scan_and_capture_request(&scanner, &server).await;

        let expected = match bind_ip {
            std::net::IpAddr::V4(v4) => format!("http://{}:18080", v4),
            std::net::IpAddr::V6(v6) => format!("http://[{}]:18080", v6),
        };
        assert_eq!(
            body["registry"]["url"], expected,
            "with nothing configured, a remote adapter must be told to pull from the \
             address it can actually reach this backend on — not the loopback fallback, \
             which inside the adapter's own network namespace is the adapter (#3169)"
        );
        let out = result.expect("positive control: a correctly-addressed scan completes");
        assert_eq!(out.findings.len(), 1);
    }

    /// An unresolvable adapter host degrades to the historical fallback
    /// rather than failing the scan before it starts.
    #[tokio::test]
    async fn test_registry_url_unresolvable_adapter_keeps_fallback() {
        let _env = RegistryEnvGuard::new();
        let scanner = ImageScanner::new("http://no-such-host.invalid:8080".to_string());
        assert_eq!(scanner.registry_url().await, "http://localhost:8080");
    }

    #[test]
    fn test_host_is_loopback() {
        assert!(host_is_loopback("localhost"));
        assert!(host_is_loopback("LOCALHOST"));
        assert!(host_is_loopback("127.0.0.1"));
        assert!(host_is_loopback("127.1.2.3"));
        assert!(host_is_loopback("[::1]"));
        assert!(!host_is_loopback("backend"));
        assert!(!host_is_loopback("192.0.2.1"));
        assert!(!host_is_loopback("[2001:db8::1]"));
    }

    #[test]
    fn test_url_host_port() {
        assert_eq!(
            url_host_port("http://scanner-adapter:8080"),
            Some(("scanner-adapter".to_string(), 8080))
        );
        // Scheme-less input and known-default ports.
        assert_eq!(
            url_host_port("scanner-adapter:8080"),
            Some(("scanner-adapter".to_string(), 8080))
        );
        assert_eq!(
            url_host_port("https://ak.example.com"),
            Some(("ak.example.com".to_string(), 443))
        );
        // IPv6 hosts keep brackets.
        assert_eq!(
            url_host_port("http://[::1]:8090"),
            Some(("[::1]".to_string(), 8090))
        );
        assert_eq!(url_host_port(""), None);
    }
}

/// GHSA-6cjp-mm5w-47wx: with guest access DISABLED, the built-in image scan's
/// own registry credential (minted through the production scanner paths) must
/// still pull a manifest and a blob from a private OCI repository through the
/// real router, and must still be refused everywhere else: an OCI write and a
/// management API read. Controls: the same pulls with guest access enabled, a
/// plain user JWT with guest access disabled, and an anonymous pull.
#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod guest_off_scan_pull_tests {
    use super::*;
    use crate::api::handlers::oci_digest::compute_sha256;
    use crate::api::handlers::oci_v2::{blob_storage_key, manifest_storage_key};
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::grype_scanner::GrypeScanner;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};

    const MANIFEST_BODY: &[u8] = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:6c1b6c1b","size":2},"layers":[]}"#;
    const LAYER_BODY: &[u8] = b"proof-6cjp guest-off layer bytes";
    const IMAGE: &str = "app";
    const TAG: &str = "v1";

    async fn get(state: &crate::api::SharedState, uri: &str, authz: &str) -> (StatusCode, String) {
        call(state, "GET", uri, authz).await
    }

    async fn call(
        state: &crate::api::SharedState,
        method: &str,
        uri: &str,
        authz: &str,
    ) -> (StatusCode, String) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("Authorization", authz)
            .body(Body::empty())
            .unwrap();
        let app = crate::api::routes::create_router(state.clone());
        let (s, b) = tdh::send(app, req).await;
        (s, String::from_utf8_lossy(&b).into_owned())
    }

    #[tokio::test]
    async fn scan_token_pulls_private_image_with_guest_access_disabled() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, repo_key, dir) = tdh::create_repo(&pool, "local", "docker").await;
        let mk = |enabled: bool| {
            tdh::build_state_with(pool.clone(), dir.to_str().unwrap(), move |c| {
                c.guest_access_enabled = enabled;
                c.guest_access_env_pinned = true;
            })
        };
        let off = mk(false);
        let on = mk(true);
        assert!(
            !off.guest_access_policy.is_enabled().await,
            "setup: guest off"
        );
        assert!(on.guest_access_policy.is_enabled().await, "setup: guest on");

        // Seed one tagged manifest and one layer blob.
        let storage = off
            .storage_for_repo(&crate::storage::StorageLocation {
                backend: "filesystem".to_string(),
                path: dir.to_string_lossy().into_owned(),
            })
            .expect("storage");
        let md = compute_sha256(MANIFEST_BODY);
        storage
            .put(
                &manifest_storage_key(&md),
                Bytes::from_static(MANIFEST_BODY),
            )
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, manifest_content_type) \
             VALUES ($1, $2, $3, $4, 'application/vnd.oci.image.manifest.v1+json')",
        )
        .bind(repo_id)
        .bind(IMAGE)
        .bind(TAG)
        .bind(&md)
        .execute(&pool)
        .await
        .unwrap();
        let bd = compute_sha256(LAYER_BODY);
        storage
            .put(&blob_storage_key(&bd), Bytes::from_static(LAYER_BODY))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
             VALUES ($1, $2, $3, $4)",
        )
        .bind(repo_id)
        .bind(&bd)
        .bind(LAYER_BODY.len() as i64)
        .bind(blob_storage_key(&bd))
        .execute(&pool)
        .await
        .unwrap();

        // The scanner identity and token minters exactly as main.rs /
        // scanner_service wire them.
        let auth = Arc::new(AuthService::new(pool.clone(), Arc::new(off.config.clone())));
        let scanner = auth
            .load_scanner_identity()
            .await
            .unwrap()
            .expect("_ak_scanner seeded by migration 138");
        let trivy_authz = ImageScanner::new("http://trivy:8090".to_string())
            .with_token_minter(auth.clone(), scanner.clone(), 300)
            .registry_authorization(&repo_key)
            .expect("trivy path mints a credential");
        let grype_tok = GrypeScanner::new("/tmp/proof-6cjp-grype".to_string())
            .with_token_minter(auth.clone(), scanner.clone(), 300)
            .test_registry_token(&repo_key)
            .expect("grype path mints a token");
        // grype's GRYPE_REGISTRY_AUTH_TOKEN is sent by its registry client as
        // `Authorization: Bearer <token>`.
        let grype_authz = format!("Bearer {grype_tok}");

        // Control credential: a plain user JWT with a grant on the repo.
        let (member, _) = tdh::create_user(&pool).await;
        sqlx::query(
            "UPDATE users SET password_changed_at = NOW() - INTERVAL '60 seconds', \
             privileges_changed_at = NOW() - INTERVAL '60 seconds' WHERE id = $1",
        )
        .bind(member)
        .execute(&pool)
        .await
        .unwrap();
        tdh::grant_repo_access(&pool, repo_id, member).await;
        let member_authz = tdh::bearer_for(&off, member).await;

        let manifest = format!("/v2/{repo_key}/{IMAGE}/manifests/{TAG}");
        let blob = format!("/v2/{repo_key}/{IMAGE}/blobs/{bd}");
        let mut results = Vec::new();
        for (label, state) in [("guest_on", &on), ("guest_off", &off)] {
            for (who, authz) in [
                ("trivy_scan", &trivy_authz),
                ("grype_scan", &grype_authz),
                ("member_jwt", &member_authz),
            ] {
                for (what, uri) in [("manifest", &manifest), ("blob", &blob)] {
                    let (s, _) = get(state, uri, authz).await;
                    results.push((label, who, what, s));
                }
                let (s, _) = call(state, "HEAD", &manifest, authz).await;
                results.push((label, who, "manifest HEAD", s));
            }
        }
        // With guest access off, the guard still refuses a scan token on
        // everything that is not an OCI read.
        let manifest_put = format!("/v2/{repo_key}/{IMAGE}/manifests/v2");
        let upload = format!("/v2/{repo_key}/{IMAGE}/blobs/uploads/");
        let mut refused = Vec::new();
        for (who, authz) in [("trivy_scan", &trivy_authz), ("grype_scan", &grype_authz)] {
            for (what, method, uri) in [
                ("manifest PUT", "PUT", manifest_put.as_str()),
                ("blob upload POST", "POST", upload.as_str()),
                ("manifest DELETE", "DELETE", manifest.as_str()),
                ("repositories GET", "GET", "/api/v1/repositories"),
                ("auth/me GET", "GET", "/api/v1/auth/me"),
            ] {
                let (s, _) = call(&off, method, uri, authz).await;
                refused.push((who, what, s));
            }
        }
        let (anon_off, _) = {
            let req = Request::builder()
                .uri(&manifest)
                .body(Body::empty())
                .unwrap();
            let (s, b) = tdh::send(crate::api::routes::create_router(off.clone()), req).await;
            (s, b)
        };

        for t in ["oci_tags", "oci_blobs"] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(&*format!(
                "DELETE FROM {t} WHERE repository_id = $1"
            )))
            .bind(repo_id)
            .execute(&pool)
            .await;
        }
        tdh::cleanup(&pool, repo_id, member).await;
        let _ = std::fs::remove_dir_all(&dir);

        assert_eq!(
            anon_off,
            StatusCode::UNAUTHORIZED,
            "control: the guard is engaged"
        );
        let bad: Vec<_> = results.iter().filter(|r| r.3 != StatusCode::OK).collect();
        assert!(bad.is_empty(), "non-200 pulls: {bad:?}");
        let let_through: Vec<_> = refused
            .iter()
            .filter(|r| r.2 != StatusCode::UNAUTHORIZED)
            .collect();
        assert!(
            let_through.is_empty(),
            "guest off: scan token not refused by the guard: {let_through:?}"
        );
    }
}
