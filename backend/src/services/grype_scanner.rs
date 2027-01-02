//! Grype vulnerability scanner.
//!
//! Two scan modes:
//!
//! - **dir mode (default)**: writes artifact content to a scan workspace,
//!   optionally extracts archives, and invokes `grype dir:<workspace>`. Used
//!   for npm tarballs, PyPI wheels, lockfiles, etc.
//! - **registry mode (#1160)**: for OCI / Docker image manifests, invokes
//!   `grype registry:<image-ref>` pointing at artifact-keeper's own OCI
//!   registry endpoint. This lets Grype pull the actual layer blobs so it can
//!   surface CVEs in the installed packages, instead of staring at the
//!   manifest JSON and returning 0 findings (the regression #966 worked
//!   around by gating Grype out of OCI artifacts entirely).
//!
//! The registry target host is taken from `AK_GRYPE_REGISTRY_HOST` (explicit
//! override) or `PEER_PUBLIC_ENDPOINT` (already configured for in-cluster
//! distribution). The fallback is `http://localhost:8080`, which is correct
//! for `cargo run` / docker-compose dev.

use async_trait::async_trait;
use bytes::Bytes;
use futures::StreamExt;
use serde::{Deserialize, Deserializer};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::io::AsyncWriteExt;
use tracing::{debug, info};

use crate::error::{AppError, Result};
use crate::models::artifact::{Artifact, ArtifactMetadata};
use crate::models::security::{RawFinding, RawPackage, Severity, VulnDbProvenance};
use crate::models::user::User;
use crate::services::auth_service::AuthService;
use crate::services::scanner_service::{
    cached_cli_version, capture_cli_version, fail_scan, format_grype_db_build,
    format_grype_version, is_oci_image_artifact, is_oci_manifest, join_oci_image_ref,
    own_scan_digest, parse_grype_db_status, parse_oci_manifest_path, resolve_scan_reference,
    target_is_oci_manifest, validate_trivy_purl, CatalogedComponent, ScanOutput,
    ScanReferenceResolution, ScanTarget, ScanWorkspace, Scanner, VersionCache, WorkspaceGuard,
    VERSION_CACHE_MISS_TTL,
};
use crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX;
use crate::storage::StorageBackend;

// ---------------------------------------------------------------------------
// Grype JSON output structures
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct GrypeReport {
    #[serde(default)]
    pub matches: Vec<GrypeMatch>,
}

#[derive(Debug, Deserialize)]
pub struct GrypeMatch {
    pub vulnerability: GrypeVulnerability,
    pub artifact: GrypeArtifact,
    /// Aliases Grype maps the primary match to. For ecosystem advisories
    /// (npm, RubyGems, etc.) Grype's primary `vulnerability.id` is frequently
    /// the GHSA identifier (e.g. `GHSA-jf85-cpcp-j695`) and the NVD `CVE-` id
    /// lives here as a related vulnerability. Consumers and the release-gate
    /// keyed on the canonical CVE id never see it unless we surface the alias.
    ///
    /// CRITICAL (#1375 / B15): in Grype's JSON this array is a TOP-LEVEL field
    /// of the *match* object (a sibling of `vulnerability` and `artifact`),
    /// NOT a field nested inside `vulnerability`. An earlier fix placed it
    /// inside `GrypeVulnerability`, so it deserialized to an empty Vec against
    /// real Grype output and the GHSA->CVE mapping silently never fired. It
    /// must live here on `GrypeMatch`. Verified against grype v0.112.0 output
    /// for lodash 4.17.4: `.matches[].relatedVulnerabilities[].id` ==
    /// "CVE-2019-10744".
    #[serde(default, rename = "relatedVulnerabilities")]
    pub related_vulnerabilities: Vec<GrypeRelatedVulnerability>,
}

#[derive(Debug, Deserialize)]
pub struct GrypeVulnerability {
    pub id: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub fix: Option<GrypeFix>,
    #[serde(default)]
    pub urls: Option<Vec<String>>,
}

/// A cross-referenced vulnerability id Grype attaches to a primary match.
/// We only care about the `id` (the alias identifier); the `namespace`
/// field is captured for completeness but unused.
#[derive(Debug, Deserialize)]
pub struct GrypeRelatedVulnerability {
    pub id: String,
    #[serde(default)]
    pub namespace: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct GrypeFix {
    #[serde(default)]
    pub versions: Vec<String>,
    #[serde(default)]
    pub state: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct GrypeArtifact {
    pub name: String,
    pub version: String,
    #[serde(rename = "type", default)]
    pub artifact_type: Option<String>,
    /// Package URL emitted by Grype v0.50+ on the matched artifact, e.g.
    /// `pkg:npm/lodash@4.17.20`. When present, this is preferred over a
    /// synthesized PURL because Grype's normalization handles edge cases
    /// (namespaced npm scopes, Maven group/artifact split, Go module
    /// path encoding) that a from-scratch builder would miss.
    #[serde(default)]
    pub purl: Option<String>,
    /// SPDX license expression emitted by some Grype-cataloged ecosystems
    /// (deb, rpm, language packages with declared metadata). Optional;
    /// many Grype matches lack a `licenses` block entirely.
    #[serde(default)]
    pub licenses: Option<Vec<GrypeLicense>>,
}

/// Per-license entry inside `artifact.licenses`.
///
/// Grype serializes this array heterogeneously: an entry is either an object
/// `{"value": "MIT", "spdxExpression": "MIT", "type": "declared"}` or a bare
/// string holding the raw declared license — which may be an SPDX id (`"BSD"`)
/// or even a URL. For example `grype log4j-core-2.14.1.jar -o json` (grype
/// v0.114.0 / syft v1.45.1) emits
/// `"licenses": ["https://www.apache.org/licenses/LICENSE-2.0.txt"]`.
///
/// A struct-only `derive(Deserialize)` rejects the string form with
/// `invalid type: string "...", expected struct GrypeLicense`, and because
/// `licenses` is nested inside the report that aborts the *entire* parse — one
/// string-shaped license turns an otherwise successful scan into a hard
/// failure. The deserializer below accepts both shapes. Only
/// `value`/`spdxExpression` are consumed downstream; the rest is informational.
#[derive(Debug)]
pub struct GrypeLicense {
    pub value: Option<String>,
    pub spdx_expression: Option<String>,
}

impl<'de> Deserialize<'de> for GrypeLicense {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        // Accept either the bare-string or the object form. `untagged` tries
        // the variants in order, so a string matches `Str` and an object falls
        // through to `Obj`.
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            /// Bare string: the raw declared license (an SPDX id or a URL).
            Str(String),
            /// Structured form: `{"value": "MIT", "spdxExpression": "MIT"}`.
            Obj {
                #[serde(default)]
                value: Option<String>,
                #[serde(default, rename = "spdxExpression")]
                spdx_expression: Option<String>,
            },
        }

        Ok(match Raw::deserialize(deserializer)? {
            Raw::Str(value) => GrypeLicense {
                value: Some(value),
                spdx_expression: None,
            },
            Raw::Obj {
                value,
                spdx_expression,
            } => GrypeLicense {
                value,
                spdx_expression,
            },
        })
    }
}

// ---------------------------------------------------------------------------
// Scanner implementation
// ---------------------------------------------------------------------------

/// Cap a captured subprocess stream at `max` bytes for inclusion in an error
/// message. Keeps the *tail* (most recent output) because Grype's failure
/// reason is typically the last line it logs before exiting. Adds a
/// `…[truncated]` marker so the caller can tell the message was clipped.
///
/// Returns an owned `String` so the result is safe to interpolate into
/// `format!`. The `s` argument is a `Cow<str>` flavor from
/// `String::from_utf8_lossy`, so an as-ref accepts both arms.
fn truncate_stream(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    // Slice on a char boundary to avoid panicking on a multibyte split.
    // `floor_char_boundary` is unstable, so walk manually.
    let start = s.len().saturating_sub(max);
    let mut boundary = start;
    while boundary < s.len() && !s.is_char_boundary(boundary) {
        boundary += 1;
    }
    format!("…[truncated]{}", &s[boundary..])
}

/// Classify a `std::io::Error` from spawning `grype` into an `AppError`.
///
/// Issue #1465: the prior implementation used a substring search on the
/// child process's stderr (`"not found" || "No such file"`) to detect "grype
/// is not installed". That heuristic mis-fired whenever grype itself printed
/// "not found" in a normal runtime error, most commonly an HTTP 404 from
/// registry-mode against an image ref the registry didn't recognize. The
/// operator saw "Grype binary not available" when grype was perfectly
/// installed; they patched their Dockerfile and the issue remained.
///
/// The correct signal is `io::ErrorKind::NotFound` returned by the spawn
/// itself, which the kernel sets when `execve()` cannot resolve the program
/// name on PATH. Any other spawn failure (permission denied, fork failure,
/// etc.) is surfaced as a generic "failed to execute Grype" so the operator
/// gets the underlying OS error.
///
/// Returned as a pure helper so the classification has a unit test that does
/// not depend on whether `grype` happens to be installed on the test host.
fn classify_grype_spawn_error(err: &std::io::Error) -> AppError {
    if err.kind() == std::io::ErrorKind::NotFound {
        AppError::Internal(
            "Grype binary not available (the `grype` executable was not \
             found on PATH; install it or use the prebuilt artifact-keeper \
             backend image which bundles grype at /usr/local/bin/grype)"
                .to_string(),
        )
    } else {
        AppError::Internal(format!("Failed to execute Grype: {}", err))
    }
}

/// Why a scan that needs grype fails on an instance without it. The scan is
/// `failed`, never clean.
pub(crate) const GRYPE_NOT_INSTALLED: &str =
    "grype is not installed on this instance, so it runs no grype scan. Run the \
     scans on scan workers built from the artifact-keeper-backend -scanner image \
     (SCAN_QUEUE_ENABLED), or use that image here";

#[cfg(windows)]
const GRYPE_EXECUTABLE: &str = "grype.exe";
#[cfg(not(windows))]
const GRYPE_EXECUTABLE: &str = "grype";

/// The `grype` executable a `PATH` value resolves to, found without running
/// anything. Empty entries are skipped: they would mean the working directory.
pub(crate) fn find_grype(path: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    std::env::split_paths(path?)
        .filter(|dir| !dir.as_os_str().is_empty())
        .map(|dir| dir.join(GRYPE_EXECUTABLE))
        .find(|candidate| is_executable(candidate))
}

/// [`find_grype`] on this process's `PATH`.
pub fn grype_on_path() -> Option<PathBuf> {
    find_grype(std::env::var_os("PATH").as_deref())
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}

/// What to tell the operator at startup when grype is not installed, and
/// whether it is an error. `None` when it is installed.
pub fn grype_absence_notice(
    installed: bool,
    scan_queue_enabled: bool,
    scan_worker_enabled: bool,
) -> Option<(bool, &'static str)> {
    match (installed, scan_queue_enabled, scan_worker_enabled) {
        (true, _, _) => None,
        (false, false, _) => Some((
            true,
            "grype is not installed and SCAN_QUEUE_ENABLED is off: every scan that needs \
             grype fails on this instance. Use the artifact-keeper-backend -scanner image, \
             or turn the scan queue on and run scan workers on that image",
        )),
        (false, true, true) => Some((
            true,
            "grype is not installed but this instance drains the scan queue \
             (SCAN_WORKER_ENABLED): its scan jobs fail. Run the scan workers on the \
             artifact-keeper-backend -scanner image and set SCAN_WORKER_ENABLED=false here",
        )),
        (false, true, false) => Some((
            false,
            "grype is not installed: hosted scans go to the scan queue for the workers. \
             Proxy scans the queue cannot carry (OCI images, catalog rescans, OS package \
             pins, fail_closed fills that are not cached) fail closed on this instance",
        )),
    }
}

/// Conservatively classify Grype stderr as evidence of a *fatal* scan failure
/// even when Grype exited 0.
///
/// #2167 (fail-closed): Grype can hit an unrecoverable OCI-layer read/catalog
/// error (`unexpected EOF` mid-stream, `failed to catalog image`) yet still
/// exit 0 with an empty `matches: []` set. Treated naively, that empty report
/// is indistinguishable from a genuinely clean image and the artifact is graded
/// A — a malicious image passes as CLEAN. This classifier lets the exit-0 path
/// detect those fatal markers and fail closed instead.
///
/// **Regression trap (the reason this set is deliberately tight):** Grype logs
/// benign progress / DB-load / cataloging *progress* lines to stderr *by
/// design* (see the `run_grype_target` comment on why we do not pass `-q`). If
/// this matched a benign token, *every* scan would start failing (an
/// availability regression plus everything showing not-clean). Only add a
/// marker here if it exclusively denotes an unrecoverable failure. Matching is
/// case-insensitive.
fn grype_output_indicates_failure(stderr: &str) -> bool {
    // Fatal, unrecoverable failure markers only. Each must be a phrase Grype
    // emits solely on a hard failure — never on a normal/progress line.
    const FATAL_MARKERS: &[&str] = &[
        "unexpected eof",
        "failed to catalog",
        "unable to load image",
        "failed to determine image source",
        "failed to read image",
        "could not fetch image",
    ];
    let lower = stderr.to_lowercase();
    FATAL_MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Turn a completed Grype invocation into a [`GrypeReport`], failing closed on
/// both non-zero exits and exit-0-with-fatal-stderr (#2167).
///
/// Split out from `run_grype_target` as a pure function so the exit-0 error
/// classification is unit-testable without spawning the real `grype` binary.
/// Extract the cataloged component list from Grype's `cyclonedx-json` BOM
/// (#3003): every package syft/grype actually identified in the target,
/// whether or not it matched a CVE.
///
/// Only `type: "library"` components are packages; the BOM also carries
/// `type: "file"` entries for the files that produced them (e.g. the
/// lockfile itself), which are not gradeable identities. Returns `None`
/// only when the BOM BYTES are unusable — unparseable JSON, or a
/// `components` value that is not an array. A VALID BOM whose `components`
/// key is absent or empty yields `Some(vec![])`: verified against grype
/// 0.118 (#4094), syft's cyclonedx-json presenter OMITS the `components`
/// key entirely when it cataloged nothing, so an absent key is the normal
/// encoding of "the engine ran and cataloged nothing" — a fail-closed
/// condition for the caller — not an absent signal.
pub(crate) fn parse_cyclonedx_catalog(bom: &[u8]) -> Option<Vec<CatalogedComponent>> {
    let v: serde_json::Value = serde_json::from_slice(bom).ok()?;
    // Grype omits the key when it cataloged nothing (#4094); an empty
    // slice and an absent key are the same catalog.
    let components: &[serde_json::Value] = match v.get("components") {
        None => &[],
        Some(c) => c.as_array()?,
    };
    Some(
        components
            .iter()
            .filter(|c| c.get("type").and_then(|t| t.as_str()) == Some("library"))
            .filter_map(|c| {
                let name = c.get("name")?.as_str()?;
                let version = c.get("version").and_then(|x| x.as_str()).unwrap_or("");
                (!name.is_empty() && !version.is_empty()).then(|| CatalogedComponent {
                    name: name.to_string(),
                    version: version.to_string(),
                })
            })
            .collect(),
    )
}

/// The outputs of ONE grype invocation.
///
/// Grype is asked for its `json` report and its `cyclonedx-json` BOM in the
/// same subprocess: these scans run inline on the proxy download path under a
/// 30s budget, so a second invocation to obtain the catalogue is not an option.
struct GrypeRun {
    /// The findings report. Drives blocking; unaffected by anything below.
    report: GrypeReport,
    /// #3003 identity-gate signal: `library` components only. Semantics are
    /// deliberately unchanged — this gate decides fail-closed serving.
    cataloged: Option<Vec<CatalogedComponent>>,
    /// Full package inventory for the SBOM. `None` means the BOM was absent or
    /// unparseable, and the caller falls back to the match-derived rows.
    inventory: Option<Vec<RawPackage>>,
}

/// CycloneDX component types that denote a PACKAGE, and are therefore SBOM
/// inventory rows.
///
/// An allowlist, not a denylist of `file`. Syft also emits a `type: "file"`
/// component per catalogued file, whose `name` is the ABSOLUTE PATH inside our
/// scan workspace (`/var/lib/artifact-keeper/scan/<uuid>/foo/bar.py`).
/// Publishing those into an SBOM would both bury the real components — a
/// postgres:16-alpine BOM carries 49 packages and 561 file entries — and leak
/// the server's internal filesystem layout to anyone who can read the SBOM. A
/// denylist would re-leak the day syft introduces another path-shaped type.
const CYCLONEDX_PACKAGE_TYPES: &[&str] =
    &["library", "application", "operating-system", "framework"];

/// Syft can put a compound declaration in a license name alongside an id
/// (#6458). Keep the previously visible first value verbatim: canonicalizing
/// it could hide a denied operand such as PSF-2.0 behind a LicenseRef.
fn cyclonedx_license(component: &serde_json::Value) -> Option<String> {
    use crate::services::spdx_licenses::{
        conjunctive_spdx_expression, is_spdx_license_reference, is_valid_spdx_identifier,
        sanitize_license_term,
    };

    let entries = component.get("licenses")?.as_array()?;
    let mut values = entries.iter().filter_map(|entry| {
        let text = entry
            .get("license")
            .and_then(|l| l.get("id").or_else(|| l.get("name")))
            .or_else(|| entry.get("expression"))
            .and_then(|v| v.as_str())?;
        (!text.trim().is_empty()).then_some(text)
    });
    let first = values.next()?;
    let mut joined = first.to_owned();
    // Only extend a single operand. A leading expression can have an
    // exact policy rule that would stop matching if we appended to it.
    if entries.len() == 1
        || !(is_valid_spdx_identifier(first) || is_spdx_license_reference(first.trim()))
    {
        return Some(joined);
    }

    let mut seen = std::collections::HashSet::from([first.trim()]);
    for value in values.map(str::trim) {
        if !seen.insert(value) {
            continue;
        }
        let term = if is_spdx_license_reference(value) {
            Some(value.to_owned())
        } else if is_valid_spdx_identifier(value) {
            sanitize_license_term(value)
        } else {
            conjunctive_spdx_expression(value)
        };
        if let Some(term) = term {
            joined.push_str(" AND ");
            joined.push_str(&term);
        }
    }
    Some(joined)
}

/// Syft records the ecosystem it catalogued a component from as a property;
/// it uses the same vocabulary as Grype's `matches[].artifact.type` (`apk`,
/// `python`, `npm`, ...), so inventory rows from either source carry
/// comparable `source_target` values.
fn cyclonedx_package_type(component: &serde_json::Value) -> Option<String> {
    let props = component.get("properties")?.as_array()?;
    props.iter().find_map(|p| {
        (p.get("name").and_then(|n| n.as_str()) == Some("syft:package:type"))
            .then(|| p.get("value").and_then(|v| v.as_str()))
            .flatten()
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    })
}

/// Extract the FULL package inventory from Grype's `cyclonedx-json` BOM.
///
/// This is the fix for the inventory half of #1273. Grype's `json` report only
/// names CVE-MATCHED artifacts, so [`GrypeScanner::convert_packages`] — which
/// reads that report — produces an inventory that is empty for a clean
/// artifact and, for a vulnerable one, lists only the vulnerable components.
/// Measured against `postgres:16-alpine`: 5 distinct matched packages versus
/// 49 catalogued libraries. An SBOM claiming 5 of 51 components looks
/// authoritative and is wrong.
///
/// Grype builds the full syft catalog on EVERY scan regardless; the
/// `cyclonedx-json` presenter is simply the output that carries it, and it is
/// requested in the same invocation (see
/// [`GrypeScanner::run_grype_with_catalog`]) so no second scan is spawned.
///
/// Returns `None` when the BOM is unparseable or has no `components` array —
/// deliberately distinct from `Some(vec![])`, so a caller can tell "no signal"
/// (fall back to the match-derived rows) from "the engine catalogued nothing".
///
/// Kept SEPARATE from [`parse_cyclonedx_catalog`] on purpose. That function
/// feeds the #3003 identity gate, which is load-bearing for fail-closed
/// serving, and it deliberately counts only `library` components. Widening it
/// to the package types below would change which artifacts pass that gate.
pub(crate) fn parse_cyclonedx_packages(bom: &[u8]) -> Option<Vec<RawPackage>> {
    let v: serde_json::Value = serde_json::from_slice(bom).ok()?;
    let components = v.get("components")?.as_array()?;
    let mut seen: std::collections::HashSet<(String, Option<String>)> =
        std::collections::HashSet::new();
    let mut packages = Vec::new();
    for c in components {
        let component_type = c.get("type").and_then(|t| t.as_str()).unwrap_or_default();
        if !CYCLONEDX_PACKAGE_TYPES.contains(&component_type) {
            continue;
        }
        let Some(name) = c
            .get("name")
            .and_then(|n| n.as_str())
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        let version = c
            .get("version")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if !seen.insert((name.to_string(), version.clone())) {
            continue;
        }
        packages.push(RawPackage {
            name: name.to_string(),
            version,
            purl: c
                .get("purl")
                .and_then(|p| p.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string),
            license: cyclonedx_license(c),
            source_target: cyclonedx_package_type(c),
        });
    }
    Some(packages)
}

/// Fold the catalogued inventory together with the match-derived rows.
///
/// The match-derived row WINS on a `(name, version)` collision. Every row
/// today's code produces therefore survives byte-for-byte, and the catalogue
/// only ever adds components — so this cannot regress an existing SBOM, only
/// complete it. (Empirically the matched set is a subset of the catalogue, but
/// relying on that would make an SBOM lose a vulnerable component the day it
/// stops being true.)
///
/// `catalog: None` means the BOM was missing or unparseable; the inventory
/// then degrades to exactly today's match-derived list rather than failing the
/// scan. A scan that blocks correctly with a thin inventory is fine; a scan
/// that fails because SBOM generation broke is not.
/// Upper bound on the inventory rows one scan may emit.
///
/// Before this change `packages` was the CVE-matched set, implicitly bounded
/// by the vulnerability database. A full catalogue has no such bound: it is
/// whatever syft finds, and a hostile artifact can manufacture components
/// (a tarball of ten thousand one-line `package.json` files). Everything
/// downstream of here — `dedupe_packages`, the `scan_packages` /
/// `proxy_scan_packages` INSERT, SBOM rendering — then runs over that count,
/// INLINE on the proxy download path inside a 30s budget.
///
/// Set well above any real catalogue (a `postgres:16-alpine` image catalogues
/// 49 packages; a Python wheel, one) and below the SBOM read path's
/// `SBOM_INVENTORY_ROW_CAP` of 50_000, so an inventory that survives this cap
/// is never silently re-truncated on read.
pub(crate) const SCAN_INVENTORY_CAP: usize = 10_000;

/// Compile-time bracket on [`SCAN_INVENTORY_CAP`]: it must stay under the SBOM
/// read path's `sbom::SBOM_INVENTORY_ROW_CAP` (50_000, itself pinned >= 30_000
/// by a test in that module), or an inventory that survives persistence would
/// be silently re-truncated on read; and comfortably above a real catalogue.
const _: () = {
    assert!(SCAN_INVENTORY_CAP < 50_000);
    assert!(SCAN_INVENTORY_CAP >= 5_000);
};

/// Fold the catalogued inventory together with the match-derived rows.
///
/// The match-derived row WINS on a `(name, version)` collision. Every row
/// today's code produces therefore survives byte-for-byte, and the catalogue
/// only ever adds components — so this cannot regress an existing SBOM, only
/// complete it. (Empirically the matched set is a subset of the catalogue, but
/// relying on that would make an SBOM lose a vulnerable component the day it
/// stops being true.) For the same reason the cap is applied to the CATALOGUE
/// contribution only: a matched row is a component with a known CVE and must
/// never be dropped from the inventory to make room.
///
/// `catalog: None` means the BOM was missing or unparseable; the inventory
/// then degrades to exactly today's match-derived list rather than failing the
/// scan. A scan that blocks correctly with a thin inventory is fine; a scan
/// that fails because SBOM generation broke is not.
///
/// Returns the merged rows and whether the catalogue was truncated, so the
/// caller can mark the scan `Partial` rather than claim a complete inventory
/// it does not have.
fn merge_inventory(
    catalog: Option<Vec<RawPackage>>,
    matched: Vec<RawPackage>,
) -> (Vec<RawPackage>, bool) {
    let Some(catalog) = catalog else {
        return (matched, false);
    };
    let mut seen: std::collections::HashSet<(String, Option<String>)> = matched
        .iter()
        .map(|p| (p.name.clone(), p.version.clone()))
        .collect();
    let mut packages = matched;
    let mut truncated = false;
    for p in catalog {
        if packages.len() >= SCAN_INVENTORY_CAP {
            truncated = true;
            break;
        }
        if seen.insert((p.name.clone(), p.version.clone())) {
            packages.push(p);
        }
    }
    if truncated {
        tracing::warn!(
            "Grype catalogued more than {} components; inventory truncated and \
             the scan marked partial. Findings are unaffected.",
            SCAN_INVENTORY_CAP
        );
    }
    (packages, truncated)
}

/// `Partial` when the inventory was capped, so the SBOM says so instead of
/// presenting a truncated component list as complete.
fn completeness_for(truncated: bool) -> crate::services::scanner_service::ScanCompleteness {
    if truncated {
        crate::services::scanner_service::ScanCompleteness::Partial
    } else {
        crate::services::scanner_service::ScanCompleteness::Complete
    }
}

fn is_java_archive(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    [".jar", ".war", ".ear"]
        .iter()
        .any(|ext| path.ends_with(ext))
}

fn parse_grype_output(
    success: bool,
    status_display: &str,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<GrypeReport> {
    let stderr_str = String::from_utf8_lossy(stderr);

    if !success {
        // Include a stdout tail too: Grype writes its progress/ETUI to
        // stderr, but a hard failure during JSON encoding can leave a
        // partial payload on stdout that is the only clue to the cause.
        // Cap each stream at 4 KiB so a runaway log does not produce a
        // megabyte-class AppError message.
        let stderr_tail = truncate_stream(&stderr_str, 4096);
        let stdout_str = String::from_utf8_lossy(stdout);
        let stdout_tail = truncate_stream(&stdout_str, 4096);
        return Err(AppError::Internal(format!(
            "Grype scan failed ({}): stderr={:?} stdout={:?}",
            status_display, stderr_tail, stdout_tail
        )));
    }

    // #2167 fail-closed: a zero exit is not sufficient. Grype can log a fatal
    // OCI-layer read/catalog error to stderr and still exit 0 with an empty
    // match set. Returning `Ok(empty)` there would grade a malicious image as
    // clean, so classify the stderr and fail closed on the tight fatal-marker
    // set. This routes through the same `fail_scan` path as a non-zero exit.
    if grype_output_indicates_failure(&stderr_str) {
        let stderr_tail = truncate_stream(&stderr_str, 4096);
        return Err(AppError::Internal(format!(
            "Grype exited 0 but reported a fatal error on stderr; the scan is \
             not trustworthy and is failing closed instead of reporting clean: \
             stderr={:?}",
            stderr_tail
        )));
    }

    serde_json::from_slice(stdout)
        .map_err(|e| AppError::Internal(format!("Failed to parse Grype output: {}", e)))
}

/// Resolve the registry host string Grype's `registry:` mode targets. The
/// first non-empty source wins, in priority order:
///   1. `AK_GRYPE_REGISTRY_HOST` — explicit override (full URL accepted).
///   2. `PEER_PUBLIC_ENDPOINT` — reused from the peer/distribution config so
///      operators don't have to set two env vars in the common case.
///   3. `http://localhost:8080` — dev fallback for `cargo run` /
///      docker-compose dev.
///
/// The returned value has any scheme (`https://`, `http://`) stripped and
/// trailing `/` trimmed, because Grype expects `host[:port]`, not a URL.
///
/// `pub(crate)` so `ImageScanner::registry_url` reuses the same host-resolution
/// logic when telling the Harbor scanner-adapter which registry to pull from.
pub(crate) fn resolve_registry_host() -> String {
    configured_registry_host().unwrap_or_else(|| normalize_registry_host("http://localhost:8080"))
}

/// The *explicitly configured* registry host, if any: `AK_GRYPE_REGISTRY_HOST`
/// then `PEER_PUBLIC_ENDPOINT`, normalized to `host[:port]`. Returns `None`
/// when neither is set, i.e. the caller would be on the `localhost:8080` dev
/// fallback. Split out of [`resolve_registry_host`] so `ImageScanner` can tell
/// "operator chose this host" apart from "dev fallback" — the fallback is only
/// correct for pullers that share the backend's network namespace (grype execs
/// in-process; the scanner-adapter does not — #3169).
pub(crate) fn configured_registry_host() -> Option<String> {
    let raw = std::env::var("AK_GRYPE_REGISTRY_HOST")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("PEER_PUBLIC_ENDPOINT")
                .ok()
                .filter(|s| !s.is_empty())
        })?;
    Some(normalize_registry_host(&raw))
}

/// Strip scheme, trailing `/`, and any embedded `user[:pass]@` credentials
/// from a registry endpoint so it can be used as a bare `host[:port]`.
fn normalize_registry_host(raw: &str) -> String {
    let no_scheme = raw
        .trim_end_matches('/')
        .trim_start_matches("https://")
        .trim_start_matches("http://");

    // Drop any `user[:pass]@` prefix in case PEER_PUBLIC_ENDPOINT was set
    // with embedded credentials (Grype reads auth from ~/.docker/config.json,
    // not the target URL; leaving creds in the host string would just
    // confuse the parser and risk leaking the secret into the JSON report's
    // `target` field on error).
    let host = match no_scheme.rsplit_once('@') {
        Some((_creds, host)) => host,
        None => no_scheme,
    };
    host.to_string()
}

/// Grype-based vulnerability scanner for packages and archives.
pub struct GrypeScanner {
    scan_workspace: String,
    /// Lazily-probed version string from `grype --version`, e.g.
    /// `grype-0.83.0`. Successful probes are cached for an hour so each scan
    /// does not pay an extra subprocess; failed probes expire after 60s so
    /// the field starts populating once the binary becomes available.
    cached_version: VersionCache,
    /// Cache the build date and scan provenance against the same file
    /// metadata, but independently: a short serve-path probe timing out
    /// must not suppress the longer provenance check at scan time.
    cached_db_build: GrypeDbStatusCache<String>,
    /// The last DB build date a probe returned, so a failed probe does not
    /// drop the date from the version token (see [`remember_db_build`]).
    last_db_build: std::sync::Mutex<Option<String>>,
    cached_db_status: GrypeDbStatusCache<VulnDbProvenance>,
    /// Optional token minter for private-repo registry pulls (#2093). When
    /// wired, a registry-mode scan of a known repository injects a short-lived,
    /// single-repo-scoped JWT into grype's child process via
    /// `GRYPE_REGISTRY_AUTH_*` so grype can pull internal/private images that
    /// anonymous pulls 401 on. Absent in the default (anonymous) wiring.
    auth: Option<Arc<AuthService>>,
    scan_identity: Option<User>,
    /// TTL (seconds) for the per-repo scan token (config
    /// `scan_token_ttl_seconds`). Only consulted when a minter is wired.
    scan_token_ttl_seconds: i64,
    /// The grype executable found on `PATH` at construction. `None` means no
    /// grype process is ever started.
    binary: Option<PathBuf>,
}

struct LocalOciBlob {
    digest: String,
    storage_key: String,
}

/// The concrete single-platform image manifest a local OCI layout is built
/// from. For a single-arch artifact this is the artifact's own manifest; for
/// an image index it is the resolved child-platform manifest (#2053).
struct LayoutManifest {
    /// `sha256:...` digest of the manifest the layout's `index.json` points at.
    digest: String,
    /// The manifest body written as the layout's referenced manifest blob.
    body: Bytes,
    /// `mediaType` for the layout descriptor (empty ⇒ omitted).
    media_type: String,
}

/// The `mediaType` to stamp on the `oci-dir:` layout descriptor for a manifest
/// body, derived from the BODY rather than from an upstream-supplied header
/// (#3003 round 2).
///
/// Grype refuses to parse a layout whose descriptor mediaType is not a
/// manifest type (`unable to parse OCI directory as an image: unexpected media
/// type ... application/octet-stream`). The header is exactly the wrong source
/// for it: it is attacker/misconfiguration-controlled, and a proxy upstream
/// that answers a manifest GET with `application/octet-stream` would make
/// EVERY image scan fail to parse. Under `fail_closed` that is an availability
/// break (every pull 423s); under `fail_open` it is a security bypass — every
/// scan is inconclusive, so every image serves unscanned with `X-AK-Scan:
/// pending`, forever.
///
/// Order of preference:
///   1. the `mediaType` the manifest declares about ITSELF (authoritative, and
///      the value the digest is computed over, so it cannot be tampered with
///      independently of the content);
///   2. the supplied header, but only when it already looks like a manifest
///      media type;
///   3. the canonical OCI image manifest type.
fn manifest_media_type_from_body(body: &[u8], header: &str) -> String {
    let declared = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("mediaType")
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
        .filter(|s| is_manifest_media_type(s));
    declared.unwrap_or_else(|| {
        if is_manifest_media_type(header) {
            header.to_string()
        } else {
            crate::formats::oci::media_types::OCI_MANIFEST.to_string()
        }
    })
}

/// Does this look like an OCI/Docker *manifest* media type (as opposed to a
/// generic binary type an upstream may have guessed)?
fn is_manifest_media_type(media_type: &str) -> bool {
    let mt = media_type.trim().to_ascii_lowercase();
    (mt.contains("vnd.oci.image.manifest")
        || mt.contains("vnd.oci.image.index")
        || mt.contains("vnd.docker.distribution.manifest"))
        && mt.contains("json")
}

fn artifact_digest(checksum_sha256: &str) -> String {
    let trimmed = checksum_sha256.trim();
    if trimmed.starts_with("sha256:") {
        trimmed.to_string()
    } else {
        format!("sha256:{}", trimmed)
    }
}

fn digest_hex(digest: &str) -> Result<&str> {
    let hex = digest.strip_prefix("sha256:").ok_or_else(|| {
        AppError::Internal(format!(
            "Grype OCI local layout only supports sha256 digests, got {}",
            digest
        ))
    })?;
    if hex.is_empty() || hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::Internal(format!(
            "Invalid sha256 digest for Grype OCI local layout: {}",
            digest
        )));
    }
    Ok(hex)
}

async fn fetch_local_oci_blobs(
    target: &ScanTarget<'_>,
    manifest_digest: &str,
) -> Result<Vec<LocalOciBlob>> {
    let Some(db) = target.db else {
        tracing::debug!(
            artifact_id = %target.artifact.id,
            "No database context available for Grype OCI local layout; falling back to registry scan"
        );
        return Ok(Vec::new());
    };
    let rows = sqlx::query(
        r#"
        SELECT mbr.blob_digest, ob.storage_key
        FROM manifest_blob_refs mbr
        JOIN oci_blobs ob
          ON ob.repository_id = mbr.repository_id
         AND ob.digest = mbr.blob_digest
        WHERE mbr.repository_id = $1
          AND mbr.manifest_digest = $2
        ORDER BY
          CASE mbr.kind WHEN 'config' THEN 0 WHEN 'layer' THEN 1 ELSE 2 END,
          mbr.blob_digest
        "#,
    )
    .bind(target.artifact.repository_id)
    .bind(manifest_digest)
    .fetch_all(db)
    .await
    .map_err(|e| {
        AppError::Database(format!(
            "Failed to load OCI blob refs for manifest {}: {}",
            manifest_digest, e
        ))
    })?;

    rows.into_iter()
        .map(|row| {
            use sqlx::Row;
            Ok(LocalOciBlob {
                digest: row.try_get("blob_digest").map_err(|e| {
                    AppError::Database(format!("Invalid OCI blob digest row: {}", e))
                })?,
                storage_key: row.try_get("storage_key").map_err(|e| {
                    AppError::Database(format!("Invalid OCI blob storage key row: {}", e))
                })?,
            })
        })
        .collect()
}

async fn copy_storage_object_to_file(
    storage: &dyn StorageBackend,
    storage_key: &str,
    path: &Path,
) -> Result<()> {
    let mut stream = storage.get_stream(storage_key).await.map_err(|e| {
        AppError::Storage(format!(
            "Failed to open OCI blob stream for key {}: {}",
            storage_key, e
        ))
    })?;
    let mut file = tokio::fs::File::create(path).await.map_err(|e| {
        AppError::Storage(format!(
            "Failed to create OCI blob file {}: {}",
            path.display(),
            e
        ))
    })?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| {
            AppError::Storage(format!(
                "Stream error while materializing OCI blob {}: {}",
                storage_key, e
            ))
        })?;
        file.write_all(&chunk).await.map_err(|e| {
            AppError::Storage(format!(
                "Failed to write OCI blob file {}: {}",
                path.display(),
                e
            ))
        })?;
    }
    file.flush().await.map_err(|e| {
        AppError::Storage(format!(
            "Failed to flush OCI blob file {}: {}",
            path.display(),
            e
        ))
    })
}

/// Paths excluded from every `dir:` workspace scan (#5262).
///
/// A Maven-built JAR embeds its own build POM at
/// `META-INF/maven/<groupId>/<artifactId>/pom.xml`. Once the scan workspace
/// unpacks the archive, syft's directory POM cataloger reads that file and
/// catalogs every DECLARED dependency, including `provided` and `test` scope,
/// as though it were shipped in the archive. A Maven plugin that declares
/// `maven-core` as `provided` was then blocked on `maven-core`'s CVEs even
/// though the consumer's Maven installation supplies that code.
///
/// Nothing that grades the archive's real contents is lost: the original
/// archive stays in the workspace, and syft's java-archive cataloger names
/// the archive and every bundled or shaded component from the
/// `pom.properties` entries inside it (the same signal the #4100 identity
/// check reads), and nested JARs remain archives it opens. Only the
/// extracted build POMs, which describe what the project was BUILT against,
/// are skipped.
///
/// The one bundled component this gives up is a shaded dependency whose
/// `pom.properties` was stripped while its `pom.xml` was kept: the
/// java-archive cataloger names components from `pom.properties` only, so
/// such a component was cataloged solely from the extracted POM. Shading
/// tools copy both files or neither, and `grype file:` on the same JAR never
/// saw it either.
///
/// Patterns are relative to the scan root; syft requires each to start with
/// `./`, `*/` or `**/`.
pub(crate) const GRYPE_DIR_EXCLUDES: &[&str] = &["**/META-INF/maven/**/pom.xml"];

/// Where `docker/Dockerfile.backend` seeds the Grype vulnerability DB, and the
/// value its `GRYPE_DB_CACHE_DIR` ENV points at. Kept in sync by
/// `test_seeded_grype_db_cache_dir_matches_the_dockerfile`.
const SEEDED_GRYPE_DB_CACHE_DIR: &str = "/home/artifact/.cache/grype";

/// The DB-related env every grype child gets, scan or probe alike.
///
/// `GRYPE_DB_AUTO_UPDATE`, `GRYPE_DB_VALIDATE_AGE` and
/// `GRYPE_CHECK_FOR_APP_UPDATE` are pinned to literal `"false"` (#1001); the
/// fourth, `GRYPE_DB_CACHE_DIR`, has no single correct literal and is
/// resolved by [`resolve_grype_db_cache_dir`] (#3434). One helper for both
/// the scan spawn and the `grype db status` provenance probe (#3014): a probe
/// that inherited only the backend's env would, in exactly the env-replacing
/// deployments the resolver exists for, look in `$HOME/.cache/grype`, find
/// nothing (or a different DB) and record the wrong vintage.
fn grype_db_env() -> Vec<(&'static str, String)> {
    let mut env = vec![
        ("GRYPE_DB_AUTO_UPDATE", "false".to_string()),
        ("GRYPE_DB_VALIDATE_AGE", "false".to_string()),
        ("GRYPE_CHECK_FOR_APP_UPDATE", "false".to_string()),
    ];
    if let Some(dir) = resolve_grype_db_cache_dir(
        std::env::var("GRYPE_DB_CACHE_DIR").ok(),
        Path::new(SEEDED_GRYPE_DB_CACHE_DIR).is_dir(),
    ) {
        env.push(("GRYPE_DB_CACHE_DIR", dir));
    }
    env
}

// Grype checks the database checksum when it reports status. A stat lets
// callers reuse the build date or provenance until the database changes.
// Keep a short refresh window if Grype does not report a usable path.
const GRYPE_DB_STATUS_TTL: Duration = Duration::from_secs(300);
const GRYPE_DB_STATUS_TIMEOUT: Duration = Duration::from_secs(30);

struct GrypeDbStatusCache<T> {
    entry: tokio::sync::Mutex<Option<GrypeDbStatus<T>>>,
    parse: fn(&str) -> Option<T>,
}

struct GrypeDbStatus<T> {
    checked_at: Instant,
    ttl: Option<Duration>,
    value: Option<T>,
    file: Option<GrypeDbFile>,
}

#[derive(PartialEq, Eq)]
struct GrypeDbFile {
    path: PathBuf,
    len: u64,
    modified: SystemTime,
    // An atomic import can preserve size and mtime while replacing the inode.
    #[cfg(unix)]
    identity: (u64, u64),
}

impl GrypeDbFile {
    async fn read(path: PathBuf) -> Option<Self> {
        let metadata = tokio::fs::metadata(&path).await.ok()?;
        if !metadata.is_file() {
            return None;
        }
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Some(Self {
            path,
            len: metadata.len(),
            modified: metadata.modified().ok()?,
            #[cfg(unix)]
            identity: (metadata.dev(), metadata.ino()),
        })
    }
}

fn grype_db_status_path(raw: &str) -> Option<PathBuf> {
    let path = if let Ok(json) = serde_json::from_str::<serde_json::Value>(raw) {
        PathBuf::from(json.get("path")?.as_str()?)
    } else {
        PathBuf::from(raw.lines().find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case("Path")
                .then(|| value.trim())
        })?)
    };
    path.is_absolute().then_some(path)
}

impl<T: Clone> GrypeDbStatusCache<T> {
    fn new(parse: fn(&str) -> Option<T>) -> Self {
        Self {
            entry: tokio::sync::Mutex::new(None),
            parse,
        }
    }

    async fn get(&self, probe: impl Future<Output = Option<String>>) -> Option<T> {
        // Hold the lock through a refresh so concurrent callers share a probe.
        let mut entry = self.entry.lock().await;
        let previous_file = entry.as_ref().and_then(|cached| cached.file.as_ref());
        let before = match previous_file {
            Some(file) => GrypeDbFile::read(file.path.clone()).await,
            None => None,
        };
        if let Some(cached) = entry.as_ref() {
            if cached.file == before
                && cached
                    .ttl
                    .is_none_or(|ttl| cached.checked_at.elapsed() < ttl)
            {
                return cached.value.clone();
            }
        }

        let started_at = SystemTime::now();
        let raw = probe.await;
        let value = raw.as_deref().and_then(self.parse);
        let mut ttl = Some(VERSION_CACHE_MISS_TTL);
        let mut file = None;
        if value.is_some() {
            ttl = Some(GRYPE_DB_STATUS_TTL);
            if let Some(path) = raw.as_deref().and_then(grype_db_status_path) {
                if let Some(after) = GrypeDbFile::read(path).await {
                    // On the first probe or a new path, a prebuilt DB can
                    // replace the one Grype read without a newer mtime.
                    // Watch the file immediately, but only trust the result
                    // indefinitely after matching stats bracket a probe.
                    ttl = if before.as_ref() == Some(&after) && after.modified <= started_at {
                        None
                    } else {
                        Some(VERSION_CACHE_MISS_TTL)
                    };
                    file = Some(after);
                }
            }
        }
        *entry = Some(GrypeDbStatus {
            checked_at: Instant::now(),
            ttl,
            value: value.clone(),
            file,
        });
        value
    }
}

/// Decide what `GRYPE_DB_CACHE_DIR` the grype child should be given, if any.
///
/// `GRYPE_DB_AUTO_UPDATE`, `GRYPE_DB_VALIDATE_AGE` and
/// `GRYPE_CHECK_FOR_APP_UPDATE` are pinned to literal `"false"` on the child
/// because a deployment config that replaces rather than appends the container
/// env would otherwise drop the Dockerfile's values. `GRYPE_DB_CACHE_DIR` was
/// the one that never got carried across, and it is the one with teeth: lose
/// it and grype falls back to `$XDG_CACHE_HOME/grype/db`, then
/// `$HOME/.cache/grype/db`. Under OpenShift's restricted-v2 SCC the process
/// runs as a UID with no passwd entry, so `HOME` is `/` — unwritable — and
/// grype exits 1 with EMPTY stdout, which the caller sees as a failed scan
/// with no findings, not as a degraded one.
///
/// It cannot be pinned to a literal the way the other three are, because
/// outside the image (`cargo run`, a dev laptop, CI) grype's own
/// `$HOME/.cache/grype` default is the right answer and forcing the image path
/// would break it. So:
///
/// - an explicit non-empty `GRYPE_DB_CACHE_DIR` in our own env always wins and
///   is passed through verbatim;
/// - otherwise, if the image's seeded DB directory is present on disk, we are
///   running in the backend image with the env wiped — name it explicitly;
/// - otherwise leave it unset and let grype use its own default.
fn resolve_grype_db_cache_dir(
    inherited: Option<String>,
    seeded_dir_exists: bool,
) -> Option<String> {
    match inherited {
        Some(value) if !value.trim().is_empty() => Some(value),
        _ if seeded_dir_exists => Some(SEEDED_GRYPE_DB_CACHE_DIR.to_string()),
        _ => None,
    }
}

/// The DB build date to put in the version token: the one just probed, which
/// is also remembered, or the last one remembered when the probe failed.
///
/// With `GRYPE_DB_AUTO_UPDATE=false` the database changes only through an
/// image or an operator import, so the last date is still the right one while
/// the probe is retried. `None` only when no probe in this process has
/// returned a date.
fn remember_db_build(
    last: &std::sync::Mutex<Option<String>>,
    probed: Option<String>,
) -> Option<String> {
    let mut last = last.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    match probed {
        Some(build) => {
            *last = Some(build.clone());
            Some(build)
        }
        None => {
            if let Some(build) = last.as_ref() {
                debug!(db_build = %build, "grype db status probe failed; keeping the last DB build date");
            }
            last.clone()
        }
    }
}

impl GrypeScanner {
    pub fn new(scan_workspace: String) -> Self {
        Self {
            scan_workspace,
            cached_version: VersionCache::new(),
            cached_db_build: GrypeDbStatusCache::new(format_grype_db_build),
            last_db_build: std::sync::Mutex::new(None),
            cached_db_status: GrypeDbStatusCache::new(parse_grype_db_status),
            auth: None,
            scan_identity: None,
            scan_token_ttl_seconds: 300,
            binary: grype_on_path(),
        }
    }

    #[cfg(test)]
    pub(crate) fn with_binary(mut self, binary: Option<PathBuf>) -> Self {
        self.binary = binary;
        self
    }

    fn installed_binary(&self) -> Result<&Path> {
        self.binary
            .as_deref()
            .ok_or_else(|| AppError::Internal(GRYPE_NOT_INSTALLED.to_string()))
    }

    /// The binary as a probe argument. `None` when grype is not installed.
    fn probe_binary(&self) -> Option<String> {
        self.binary
            .as_deref()
            .map(|b| b.to_string_lossy().into_owned())
    }

    /// Attach a token minter so registry-mode scans of a known repository pull
    /// with a short-lived, single-repo-scoped JWT (#2093). The identity is the
    /// scanner service account; the token is minted per scan via
    /// `AuthService::generate_scan_token` and injected into grype's child
    /// process env — NEVER written to a file or logged.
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

    /// Assemble the `GRYPE_REGISTRY_AUTH_*` child-process env pairs for a
    /// registry pull. Pure fn (no minting / no I/O) so it is directly
    /// unit-testable: given the resolved registry `authority` (host) and an
    /// optional bearer `token`, it returns the env vars grype's registry
    /// client consumes. Returns an empty vec when there is no token (anonymous
    /// pull — the legacy behavior). `GRYPE_REGISTRY_INSECURE_USE_HTTP` is set
    /// because the in-cluster / dev registry endpoint is plain HTTP.
    fn grype_registry_auth_env(
        authority: &str,
        token: Option<&str>,
    ) -> Vec<(&'static str, String)> {
        match token {
            Some(t) => vec![
                ("GRYPE_REGISTRY_AUTH_AUTHORITY", authority.to_string()),
                ("GRYPE_REGISTRY_AUTH_TOKEN", t.to_string()),
                ("GRYPE_REGISTRY_INSECURE_USE_HTTP", "true".to_string()),
            ],
            None => Vec::new(),
        }
    }

    /// Mint the registry-auth env for a scoped registry pull of `repo_key`, or
    /// an empty vec for an anonymous pull (no minter wired, or no repo key).
    /// The minted token is single-repo-scoped and short-lived; NEVER logged.
    fn registry_auth_env_for_repo(&self, repo_key: Option<&str>) -> Vec<(&'static str, String)> {
        let token = match (repo_key, &self.auth, &self.scan_identity) {
            (Some(key), Some(auth), Some(user)) => {
                match auth.generate_scan_token(user, key, self.scan_token_ttl_seconds) {
                    Ok(t) => Some(t),
                    Err(e) => {
                        // Degrade to an anonymous pull; the scan still
                        // fails-closed downstream if the (now anonymous) pull
                        // is rejected. Never include token material in the log.
                        info!("Grype registry token minting failed: {}", e);
                        None
                    }
                }
            }
            _ => None,
        };
        Self::grype_registry_auth_env(&resolve_registry_host(), token.as_deref())
    }

    /// Build the `<host>/<name><sep><reference>` image ref that Grype's
    /// `registry:` mode expects. `<sep>` is `:` for tags and `@` for digest
    /// references per the OCI distribution spec; see `join_oci_image_ref`.
    /// The host comes from the first non-empty of:
    ///   1. `AK_GRYPE_REGISTRY_HOST` (explicit override; full URL accepted,
    ///      scheme is stripped before Grype sees it).
    ///   2. `PEER_PUBLIC_ENDPOINT` (already configured for in-cluster distribution).
    ///   3. `http://localhost:8080` (dev fallback).
    ///
    /// Returns `None` if the artifact is not at a recognizable
    /// `v2/<name>/manifests/<ref>` path; the caller skips Grype rather than
    /// falling through to dir mode (which would resurrect #966's zero-
    /// findings-on-manifest-JSON bug).
    /// `body` is the in-hand manifest body for the artifact (the orchestrator
    /// loads it and threads it through `scan`). For a multi-arch image index it
    /// is used to resolve a concrete scannable child-platform digest before the
    /// host/name qualification and join (#1971); any other body is addressed by
    /// the artifact's own digest ([`own_scan_digest`]). Applicability gates have
    /// no body at gate time and pass `None`, which keeps the path's reference:
    /// gating stays on the PATH only, and nothing is scanned with that ref.
    pub(crate) fn build_registry_image_ref(
        artifact: &Artifact,
        body: Option<&[u8]>,
    ) -> Option<String> {
        let (name, reference) = parse_oci_manifest_path(&artifact.path)?;
        let resolved = match body {
            Some(body) => own_scan_digest(body, &artifact.checksum_sha256),
            None => reference.to_string(),
        };
        let host = resolve_registry_host();
        let qualified_name = format!("{}/{}", host, name);
        Some(join_oci_image_ref(&qualified_name, &resolved))
    }

    /// Build the Grype registry image ref using the owning repository routing
    /// key supplied by scanner orchestration.
    ///
    /// Stored OCI artifact paths intentionally omit the repository key
    /// (`v2/<image>/manifests/<reference>`), while the external Artifact Keeper
    /// route is `/v2/<repo_key>/<image>/manifests/<reference>`. Always
    /// prepending the owning repository key makes direct local/remote scans
    /// routable and also keeps mirror-cache scans deterministic by targeting
    /// the stored artifact's repository instead of relying on default mirror
    /// fallback.
    pub(crate) fn build_registry_image_ref_for_repo(
        artifact: &Artifact,
        repository_key: &str,
        _repository_type: &str,
        body: Option<&[u8]>,
    ) -> Option<String> {
        let (name, reference) = parse_oci_manifest_path(&artifact.path)?;
        let resolved = match body {
            Some(body) => own_scan_digest(body, &artifact.checksum_sha256),
            None => reference.to_string(),
        };
        let host = resolve_registry_host();
        let qualified_name = format!("{}/{}/{}", host, repository_key, name);
        Some(join_oci_image_ref(&qualified_name, &resolved))
    }

    /// Single source of truth for the OCI `registry:` image ref used by the
    /// production scan dispatch (`is_applicable_for_target` and
    /// `scan_target`).
    ///
    /// This intentionally delegates to the **repository-scoped** builder, not
    /// the legacy path-only `build_registry_image_ref`. Stored OCI artifact
    /// paths omit the routing key (`v2/<image>/manifests/<ref>`), but the
    /// external `/v2/` route that Grype pulls from is
    /// `/v2/<repo_key>/<image>/manifests/<ref>` (see `oci_v2::resolve_repo`,
    /// which splits the first path segment as the repository key). Issue #1903:
    /// dispatching through the path-only builder produced
    /// `<host>/<image>:<tag>`, which Grype resolved to `/v2/<image>/manifests/...`
    /// and the registry rejected with `NAME_UNKNOWN` because no repository
    /// named `<image>` exists. Threading the owning repository key restores a
    /// routable `<host>/<repo_key>/<image>:<tag>` ref.
    ///
    /// `body` is the in-hand manifest body used for index→child resolution
    /// (#1971); applicability gating passes `None` so it stays path-only.
    fn oci_registry_target(
        artifact: &Artifact,
        target: &ScanTarget<'_>,
        body: Option<&[u8]>,
    ) -> Option<String> {
        Self::build_registry_image_ref_for_repo(
            artifact,
            target.repository_key,
            target.repository_type,
            body,
        )
    }

    async fn scan_oci_registry_ref(
        &self,
        artifact: &Artifact,
        image_ref: String,
        repo_key: Option<&str>,
    ) -> Result<ScanOutput> {
        let target = format!("registry:{}", image_ref);
        info!("Grype OCI registry scan target: {}", target);

        // Mint a per-repository scoped pull token when a minter is wired and we
        // know the owning repo (production `scan_target` path). Legacy keyless
        // scans pull anonymously (empty env), preserving prior behavior.
        let auth_env = self.registry_auth_env_for_repo(repo_key);
        let run = match self.run_grype_target(&target, &auth_env).await {
            Ok(run) => run,
            Err(e) => {
                return Err(fail_scan("Grype OCI scan", artifact, &e, None).await);
            }
        };

        let findings = Self::convert_findings(&run.report);
        let (packages, truncated) =
            merge_inventory(run.inventory, Self::convert_packages(&run.report));
        info!(
            "Grype OCI scan complete for {}: {} vulnerabilities, {} components",
            artifact.name,
            findings.len(),
            packages.len()
        );
        // #1273: emit a `packages` list (not `findings_only`) so the SBOM
        // carries the components Grype cataloged. ScanCompleteness stays
        // Complete; the partial-scan signal is reserved for Trivy's
        // parser-skipped lockfiles.
        Ok(ScanOutput {
            findings,
            packages,
            scan_completeness: completeness_for(truncated),
            // Registry mode does not feed the #3003 identity gate; unchanged.
            cataloged: None,
            vuln_db: None,
        })
    }

    async fn scan_oci_layout_dir(
        &self,
        artifact: &Artifact,
        target: &ScanTarget<'_>,
        content: &Bytes,
    ) -> Result<Option<ScanOutput>> {
        let Some(mut layout_dir) = self
            .prepare_local_oci_layout(artifact, target, content)
            .await?
        else {
            return Ok(None);
        };

        let grype_target = format!("oci-dir:{}", layout_dir.to_string_lossy());
        info!("Grype OCI local layout scan target: {}", grype_target);
        // Keep the BOM out of the layout tree: grype scans the whole dir. It
        // is a SIBLING of the guarded directory, so the guard is told to own
        // it too — otherwise a budget expiring while grype runs leaves it
        // behind, one fresh file per attempt (#3565).
        let bom_path = layout_dir.with_extension("grype-bom.json");
        layout_dir.own_sidecar(bom_path.clone());
        // Local OCI layout: no registry pull, so no registry-auth env. The
        // catalog side channel (#3003 PR-2) rides the same single invocation
        // so the inline OCI proxy gate can tell "clean" from "graded nothing".
        let result = match self
            .run_grype_with_catalog(&grype_target, Some(&bom_path), &[], &[])
            .await
        {
            Ok(run) => {
                let findings = Self::convert_findings(&run.report);
                let (packages, truncated) =
                    merge_inventory(run.inventory, Self::convert_packages(&run.report));
                let cataloged = run.cataloged;
                info!(
                    "Grype OCI local layout scan complete for {}: {} vulnerabilities, {} components, {} cataloged",
                    artifact.name,
                    findings.len(),
                    packages.len(),
                    cataloged.as_ref().map_or(0, |c| c.len()),
                );
                Ok(ScanOutput {
                    findings,
                    packages,
                    scan_completeness: completeness_for(truncated),
                    cataloged,
                    vuln_db: None,
                })
            }
            Err(e) => Err(fail_scan(
                "Grype OCI local layout scan",
                artifact,
                &e,
                Some(&mut layout_dir),
            )
            .await),
        };

        layout_dir.cleanup().await;

        result.map(Some)
    }

    /// Resolve the concrete single-platform image manifest the local OCI
    /// layout should be built from.
    ///
    /// For a single-arch image manifest the artifact's own manifest digest and
    /// in-hand body are used directly (`mediaType` from `artifact.content_type`).
    ///
    /// For an image **index** / manifest list (#2053 follow-up), the artifact's
    /// own manifest digest has no `manifest_blob_refs` rows (per migration 120,
    /// only image manifests record config+layer edges), so the local-layout
    /// path previously gave up and fell back to the broken `registry:` scan.
    /// Instead we reuse [`resolve_scan_reference`] to pick a concrete scannable
    /// child-platform digest, load that child manifest body from its
    /// `oci-manifests/<digest>` storage key, and build the layout from the
    /// **child** manifest (whose config+layer edges DO exist). The child
    /// manifest body itself becomes the layout's single referenced manifest.
    ///
    /// Returns `None` when the index cannot be resolved to a local child
    /// manifest (no storage context, missing child body), so the caller keeps
    /// the existing `registry:` fallback.
    async fn resolve_layout_manifest(
        &self,
        artifact: &Artifact,
        target: &ScanTarget<'_>,
        reference: &str,
        content: &Bytes,
    ) -> Result<Option<LayoutManifest>> {
        let artifact_manifest_digest = artifact_digest(&artifact.checksum_sha256);

        // Single-arch / malformed / non-index bodies pass through unchanged so
        // the dominant path is byte-for-byte identical to before.
        let child_digest = match resolve_scan_reference(content, reference) {
            ScanReferenceResolution::ResolvedIndexChild(digest) => digest,
            ScanReferenceResolution::Passthrough(_)
            | ScanReferenceResolution::UnresolvableIndex(_) => {
                return Ok(Some(LayoutManifest {
                    digest: artifact_manifest_digest,
                    media_type: manifest_media_type_from_body(content, &artifact.content_type),
                    body: content.clone(),
                }));
            }
        };

        // The body is an image index. The child manifest is stored under its
        // own `oci-manifests/<digest>` key with its config+layer edges recorded
        // in `manifest_blob_refs`; load that body and build the layout from it.
        let Some(storage) = target.storage else {
            tracing::debug!(
                artifact_id = %artifact.id,
                "No storage context available to resolve OCI index child for Grype; falling back to registry scan"
            );
            return Ok(None);
        };
        // Validate the child digest shape before using it in a storage key.
        digest_hex(&child_digest)?;
        let child_key = format!("{}{}", OCI_MANIFEST_STORAGE_PREFIX, child_digest);
        let child_body = match storage.get(&child_key).await {
            Ok(body) => body,
            Err(e) => {
                tracing::debug!(
                    artifact_id = %artifact.id,
                    child_digest = %child_digest,
                    "OCI index child manifest unavailable from local storage ({}); falling back to registry scan",
                    e
                );
                return Ok(None);
            }
        };

        // Prefer the child manifest's own declared mediaType; fall back to the
        // generic OCI image manifest type so the oci-dir descriptor is valid.
        // Single-sourced with the passthrough branch so neither can start
        // trusting a header the upstream controls.
        let media_type = manifest_media_type_from_body(&child_body, "");

        Ok(Some(LayoutManifest {
            digest: child_digest,
            body: child_body,
            media_type,
        }))
    }

    async fn prepare_local_oci_layout(
        &self,
        artifact: &Artifact,
        target: &ScanTarget<'_>,
        content: &Bytes,
    ) -> Result<Option<WorkspaceGuard>> {
        let (image_name, reference) = parse_oci_manifest_path(&artifact.path).ok_or_else(|| {
            AppError::Internal(format!(
                "Grype OCI local layout: invalid OCI manifest path {}",
                artifact.path
            ))
        })?;
        let Some(layout_manifest) = self
            .resolve_layout_manifest(artifact, target, reference, content)
            .await?
        else {
            return Ok(None);
        };
        let manifest_digest = layout_manifest.digest;
        let manifest_body = layout_manifest.body;
        let manifest_media_type = layout_manifest.media_type;
        let blobs = fetch_local_oci_blobs(target, &manifest_digest).await?;
        if blobs.is_empty() {
            tracing::debug!(
                artifact_id = %artifact.id,
                manifest_digest = %manifest_digest,
                "No local OCI blob refs available for Grype; falling back to registry scan"
            );
            return Ok(None);
        }
        let Some(storage) = target.storage else {
            tracing::debug!(
                artifact_id = %artifact.id,
                "No storage context available for Grype OCI local layout; falling back to registry scan"
            );
            return Ok(None);
        };

        // Per scan job, not per artifact (#4668): a second scan of the same
        // image used to `remove_dir_all` the layout the first was reading.
        let layout_dir = PathBuf::from(&self.scan_workspace)
            .join("grype-oci")
            .join(format!(
                "{}-{}",
                artifact.id,
                crate::services::scanner_service::scan_job_suffix()
            ));

        let blob_dir = layout_dir.join("blobs").join("sha256");
        tokio::fs::create_dir_all(&blob_dir).await.map_err(|e| {
            AppError::Storage(format!(
                "Failed to create Grype OCI layout workspace {}: {}",
                blob_dir.display(),
                e
            ))
        })?;

        // The layout tree exists from here on. Copying every image blob out of
        // storage below is the slowest thing this scanner does and runs inside
        // the OCI inline budget, so ownership passes to a guard now: a timeout
        // landing mid-copy removes the tree instead of leaking an image-sized
        // staging directory (#3565).
        let layout_dir = WorkspaceGuard::new(layout_dir);

        tokio::fs::write(
            layout_dir.join("oci-layout"),
            br#"{"imageLayoutVersion":"1.0.0"}"#,
        )
        .await
        .map_err(|e| AppError::Storage(format!("Failed to write OCI layout marker: {}", e)))?;

        let manifest_path = blob_dir.join(digest_hex(&manifest_digest)?);
        tokio::fs::write(&manifest_path, &manifest_body)
            .await
            .map_err(|e| {
                AppError::Storage(format!(
                    "Failed to write OCI manifest blob {}: {}",
                    manifest_path.display(),
                    e
                ))
            })?;

        for blob in blobs {
            let out_path = blob_dir.join(digest_hex(&blob.digest)?);
            copy_storage_object_to_file(storage, &blob.storage_key, &out_path).await?;
        }

        let mut descriptor = serde_json::json!({
            "mediaType": manifest_media_type,
            "digest": manifest_digest,
            "size": manifest_body.len(),
            "annotations": {
                "org.opencontainers.image.ref.name": reference,
                "io.artifact-keeper.repository": target.repository_key,
                "io.artifact-keeper.image": image_name,
            }
        });
        if manifest_media_type.is_empty() {
            descriptor
                .as_object_mut()
                .and_then(|o| o.remove("mediaType"));
        }
        let index = serde_json::json!({
            "schemaVersion": 2,
            "manifests": [descriptor],
        });
        let index_bytes = serde_json::to_vec(&index)
            .map_err(|e| AppError::Internal(format!("Failed to encode OCI index: {}", e)))?;
        tokio::fs::write(layout_dir.join("index.json"), index_bytes)
            .await
            .map_err(|e| AppError::Storage(format!("Failed to write OCI index: {}", e)))?;

        Ok(Some(layout_dir))
    }

    /// Run grype against the workspace directory.
    /// Dir-mode scan that ALSO captures what Grype cataloged (#3003).
    ///
    /// Grype's `json` report only names CVE-MATCHED artifacts, so a
    /// zero-match report cannot distinguish "nothing vulnerable here" from
    /// "nothing was catalogable here" — the blindness that let a vulnerable
    /// npm tarball and an ordinary PyPI sdist serve as clean. Its
    /// `cyclonedx-json` presenter emits the FULL catalog (every component
    /// syft found, matched or not), so we ask for both in the SAME
    /// invocation: no second scan, no extra extraction, one subprocess.
    ///
    /// The catalog is a best-effort side channel: if the BOM cannot be
    /// written or parsed we return `None` (rather than failing the scan), and
    /// `None` means "no catalog signal", which the caller's assessment gate
    /// treats as "keep prior behavior".
    async fn run_grype_dir_with_catalog(&self, workspace: &mut WorkspaceGuard) -> Result<GrypeRun> {
        let dir_arg = format!("dir:{}", workspace.to_string_lossy());
        // Keep the BOM out of the scanned tree: writing it inside `workspace`
        // would make the next catalog include our own artifact. The parent
        // directory holds `workspace` itself, so it exists. Being a SIBLING
        // puts it outside what the guard removes, so hand it to the guard
        // explicitly — a budget expiring while grype runs (the dominant
        // timeout point) drops the future before the unlink below, and every
        // attempt mints a fresh one (#3565).
        let bom_path = workspace.with_extension("grype-bom.json");
        workspace.own_sidecar(bom_path.clone());
        self.run_grype_with_catalog(&dir_arg, Some(&bom_path), &[], GRYPE_DIR_EXCLUDES)
            .await
    }

    /// Target-agnostic core of [`run_grype_dir_with_catalog`], shared with the
    /// `oci-dir:` layout scan (#3003 PR-2) so the OCI inline proxy gate gets
    /// the same catalog signal the file formats do. One grype subprocess per
    /// scan: the json report and the cyclonedx BOM come from the SAME
    /// invocation (a second scan would double the inline budget on every
    /// proxy pull).
    async fn run_grype_with_catalog(
        &self,
        scan_arg: &str,
        bom_path: Option<&Path>,
        auth_env: &[(&'static str, String)],
        excludes: &[&str],
    ) -> Result<GrypeRun> {
        let mut command = tokio::process::Command::new(self.installed_binary()?);
        // `tokio::process::Command` defaults `kill_on_drop` to `false`. This
        // spawn runs inside a caller-supplied `tokio::time::timeout` (the
        // inline proxy gate's PROXY_SCAN_INLINE_BUDGET /
        // OCI_PROXY_SCAN_INLINE_BUDGET, or the rescan endpoint's wider
        // proxy_rescan_budget, #3455): when the timeout fires it drops the
        // scan future, and without this the grype child is ORPHANED and runs
        // to completion unsupervised. Widening the rescan budget without this
        // would let timed-out rescans stack orphaned grype processes on
        // exactly the resource-constrained boxes #3455 targets.
        command.kill_on_drop(true);
        // `-o json` on stdout is the findings contract and never changes. The
        // second `-o` MUST carry `=<path>`: two stdout presenters conflict and
        // grype refuses the run.
        //
        // CAUTION, verified against grype 0.113.0 and the 0.117.0 that ships
        // in the backend image: if the BOM path is not
        // writable grype exits 1 with EMPTY stdout — the whole scan fails,
        // findings included. The directory must therefore be known to exist
        // before the BOM is requested at all, which is why this is an `Option`
        // and why the callers that cannot guarantee a directory pass `None`.
        match bom_path {
            Some(path) => {
                command.args([
                    scan_arg,
                    "-o",
                    "json",
                    "-o",
                    &format!("cyclonedx-json={}", path.to_string_lossy()),
                ]);
            }
            None => {
                command.args([scan_arg, "-o", "json"]);
            }
        }
        // The DB-related env (see the doc comment on `run_grype_target`),
        // shared with the `grype db status` provenance probe (#3014) so the
        // probe describes the DB this child actually grades against.
        for (key, value) in grype_db_env() {
            command.env(key, value);
        }
        // Registry-auth env for a scoped private-repo pull (#2093). Applied as
        // child-process env only — never persisted or logged. Empty for local
        // (dir-mode / oci-dir-mode) and anonymous registry scans.
        for (key, value) in auth_env {
            command.env(key, value);
        }
        // Path exclusions for `dir:` scans (#5262); empty for every other
        // target.
        for pattern in excludes {
            command.args(["--exclude", pattern]);
        }
        // #7258: grype's image library (stereoscope) stages image layers under
        // TMPDIR. Left to the process default that is /tmp, which deployments
        // size small (the chart's backend emptyDir is 256Mi), so one image scan
        // could evict the pod. Give each run a private directory inside the
        // scan workspace, the volume sized for scans. Dropped (and removed)
        // when this function returns or its future is cancelled, which also
        // cleans up after a run killed mid-scan. If it cannot be created the
        // child keeps the inherited TMPDIR, as before.
        let tmp_dir = self.grype_tmp_dir();
        if let Some(dir) = &tmp_dir {
            command.env("TMPDIR", dir.path());
        }
        // #5942: bounded by SCANNER_PROCESS_TIMEOUT_SECS when set; past it
        // the child is killed (kill_on_drop above).
        let output =
            crate::services::scanner_service::wait_scanner_process("grype", command.output())
                .await?
                .map_err(|e| classify_grype_spawn_error(&e))?;

        let report = parse_grype_output(
            output.status.success(),
            &output.status.to_string(),
            &output.stdout,
            &output.stderr,
        );

        // Both signals come from the SAME BOM bytes and the same invocation.
        // `cataloged` keeps its #3003 identity-gate semantics (library
        // components only); `inventory` is the SBOM package list. Since
        // #4094 a valid BOM with NO `components` key yields
        // `cataloged = Some(vec![])` (grype omits the key when it catalogs
        // nothing) while `inventory` stays `None` (no signal — fall back to
        // the match-derived rows); the divergence is deliberate.
        let (cataloged, inventory) = match bom_path {
            Some(path) => match tokio::fs::read(path).await {
                Ok(bytes) => (
                    parse_cyclonedx_catalog(&bytes),
                    parse_cyclonedx_packages(&bytes),
                ),
                Err(e) => {
                    debug!("Grype catalog BOM unavailable at {}: {}", path.display(), e);
                    (None, None)
                }
            },
            None => (None, None),
        };
        if let Some(path) = bom_path {
            let _ = tokio::fs::remove_file(path).await;
        }

        Ok(GrypeRun {
            report: report?,
            cataloged,
            inventory,
        })
    }

    /// A private TMPDIR for one grype run under `<scan workspace>/grype-tmp`
    /// (#7258); see [`Self::run_grype_with_catalog`]. `None` when it cannot be
    /// created: the scan then runs with the inherited TMPDIR rather than fail.
    fn grype_tmp_dir(&self) -> Option<tempfile::TempDir> {
        let parent = PathBuf::from(&self.scan_workspace).join("grype-tmp");
        let created = std::fs::create_dir_all(&parent)
            .and_then(|()| tempfile::Builder::new().prefix("run-").tempdir_in(&parent));
        match created {
            Ok(dir) => Some(dir),
            Err(e) => {
                tracing::warn!(
                    "Cannot create a Grype temp directory under {}: {}. Grype \
                     uses the process temp directory for this scan.",
                    parent.display(),
                    e
                );
                None
            }
        }
    }

    /// A BOM sidecar path for a target with no scan workspace of its own
    /// (registry mode). Returns `None` — meaning "run without the BOM" — when
    /// the directory cannot be created, because requesting a BOM at an
    /// unwritable path fails the ENTIRE scan (see
    /// [`Self::run_grype_with_catalog`]). Losing the inventory is acceptable;
    /// losing the findings is not.
    async fn bom_sidecar_path(&self) -> Option<PathBuf> {
        let dir = PathBuf::from(&self.scan_workspace).join("grype-bom");
        if let Err(e) = tokio::fs::create_dir_all(&dir).await {
            tracing::warn!(
                "Cannot create Grype BOM directory {}: {}. Scanning without a \
                 component inventory; findings are unaffected.",
                dir.display(),
                e
            );
            return None;
        }
        Some(dir.join(format!("{}.json", uuid::Uuid::new_v4())))
    }

    /// Run grype against an arbitrary target string (e.g. `dir:/path`,
    /// `registry:host/name:tag`). Centralized so both modes share output
    /// parsing and "binary not installed" handling.
    ///
    /// Two behaviors worth calling out:
    ///
    /// 1. We do **not** pass `-q`. Grype's `-q` flag suppresses *all* logging,
    ///    including the messages it writes on a DB-load/refresh failure. With
    ///    `-q`, an exit-1 failure surfaces to the caller as `"Grype scan
    ///    failed (exit status: 1): "` with an empty stderr slot — which is
    ///    exactly what release-gate #1001-followup reported. Letting Grype
    ///    log to stderr keeps the JSON report on stdout (Grype separates
    ///    structured output from logging) while preserving a useful error
    ///    payload on the failure path.
    ///
    /// 2. We pin the DB-update-related env vars defensively. Grype defaults
    ///    `db.auto-update=true` and `db.validate-age=true`. With those
    ///    defaults, after the pre-seeded DB ages past `db.max-allowed-built-
    ///    age` (5 days), Grype tries to fetch a fresh copy from
    ///    grype.anchore.io, which fails in network-restricted environments
    ///    (ARC runner pods, release-gate jobs) and exits 1. The Dockerfile
    ///    also sets these vars, but injecting them here means the scanner
    ///    keeps working under deployment configs that wipe inherited env
    ///    (Helm charts, k8s `env:` blocks that replace rather than append).
    ///    See artifact-keeper#1001 and PR #1002 (commit 23d9743).
    ///
    ///    `GRYPE_DB_CACHE_DIR` is the fourth variable in that set and is
    ///    handled the same way, via `resolve_grype_db_cache_dir` rather than a
    ///    pinned literal (the correct value differs inside and outside the
    ///    image). It was previously image-ENV-only, which meant the exact
    ///    deployment shape this note describes pointed grype at
    ///    `$HOME/.cache/grype` — `/` under restricted-v2 — and failed the scan
    ///    outright. See #3434.
    async fn run_grype_target(
        &self,
        target: &str,
        auth_env: &[(&'static str, String)],
    ) -> Result<GrypeRun> {
        // Issue #1465: detect "grype binary missing from PATH" via the
        // io::ErrorKind of the spawn failure, NOT a substring search on
        // stderr. The previous implementation classified any non-zero exit
        // whose stderr contained "not found" or "No such file" as a missing
        // binary, but those phrases also appear in normal grype runtime
        // errors (registry-mode HTTP 404 "manifest not found", DB cache
        // "no such file" when the seeded DB volume is missing, etc.). The
        // user-visible result was a misleading "Grype binary not available"
        // log on a perfectly-installed grype with an unreachable registry
        // ref, sending operators down a wild-goose chase patching their
        // Docker image. The kernel already gives us a precise NotFound
        // signal when execve() cannot resolve "grype"; use that.
        // Delegates to the single grype spawn site, which pins the same env
        // vars, omits `-q` for the same reason, and classifies a missing
        // binary off the spawn error rather than a stderr substring.
        //
        // A registry-mode scan has no workspace directory of its own, so the
        // BOM sidecar is best-effort: `None` runs exactly today's
        // `[target, "-o", "json"]` invocation.
        let bom_path = self.bom_sidecar_path().await;
        self.run_grype_with_catalog(target, bom_path.as_deref(), auth_env, &[])
            .await
    }

    /// Convert Grype matches into `RawFinding` values.
    ///
    /// `affected_component` holds the bare package name. Earlier versions of
    /// this method appended the artifact type in parentheses (e.g. `log4j-core
    /// (java-archive)`), but #1311 aligned the image-scanner code path with
    /// the filesystem-scanner contract from #903: cross-source join keys
    /// (SBOM, CVE-mapping, UI) need the raw name, and any type information
    /// belongs in a separate column rather than smuggled inside the name
    /// string.
    ///
    /// Companion package inventory is emitted by [`convert_packages`] so that
    /// SBOM generation reflects the components Grype matched on even when the
    /// co-resident Trivy filesystem scanner missed them (a transitive
    /// node_module nested deeper than Trivy's lockfile parser walked, an
    /// ecosystem Trivy lacks a parser for, etc. — see #1273).
    fn convert_findings(report: &GrypeReport) -> Vec<RawFinding> {
        report
            .matches
            .iter()
            .map(|m| {
                // B15: Grype's primary `id` for an ecosystem advisory is often
                // the GHSA id, with the canonical NVD CVE in
                // `relatedVulnerabilities`. Surface the CVE id as the finding's
                // `cve_id` so downstream consumers (and the release-gate, which
                // keys on `CVE-2019-10744`) can join on the well-known id. The
                // GHSA id is retained in the title so neither identifier is
                // lost.
                let primary_id = &m.vulnerability.id;
                let canonical_cve = canonical_cve_id(primary_id, &m.related_vulnerabilities);
                RawFinding {
                    // #3294: one shared classifier for every adapter, replacing
                    // this call site's own `from_str_loose(..)
                    // .unwrap_or(Severity::Info)`. Grype's `Negligible` maps to
                    // Info because it is RECOGNISED (an explicit distro triage
                    // grade), while an ungraded `Unknown` fails closed at High
                    // as of #3306.
                    severity: Severity::from_scanner_token(&m.vulnerability.severity),
                    title: format!("{} in {}", primary_id, m.artifact.name),
                    description: m.vulnerability.description.clone(),
                    cve_id: Some(canonical_cve),
                    // Bare package name; matches scanner_service::convert_trivy_findings
                    // so SBOM / CVE-mapping consumers can join on the raw name.
                    affected_component: Some(m.artifact.name.clone()),
                    affected_version: Some(m.artifact.version.clone()),
                    fixed_version: m
                        .vulnerability
                        .fix
                        .as_ref()
                        .and_then(|f| f.versions.first().cloned()),
                    source: Some("grype".to_string()),
                    source_url: m
                        .vulnerability
                        .urls
                        .as_ref()
                        .and_then(|u| u.first().cloned()),
                    finding_class: crate::models::security::FindingClass::Vulnerability,
                }
            })
            .collect()
    }

    /// Convert Grype matches into [`RawPackage`] inventory rows (#1273).
    ///
    /// Grype's JSON output names every package it finds a CVE for inside the
    /// `matches[].artifact` block. Persisting those as `scan_packages` rows
    /// makes the SBOM read path (`extract_dependencies_for_artifact`) surface
    /// the vulnerable component in the CycloneDX/SPDX `components` list, even
    /// when the co-resident Trivy filesystem scanner did not enumerate it —
    /// the bug reported in #1273 where a Grype CVE lands on a transitive
    /// node_module that Trivy's package-lock parser walked past.
    ///
    /// One package can carry multiple CVEs (Grype emits one match per CVE),
    /// so we dedupe by `(name, version)` to keep the inventory list small
    /// and to mirror the database's `scan_packages_unique_per_scan` index:
    /// the DB would reject duplicates anyway, but pre-deduping cuts the
    /// INSERT volume and avoids the per-row metric incrementing on rows
    /// the index drops.
    ///
    /// PURL preference order, mirroring the spec recommendation:
    /// 1. Grype's own `artifact.purl` when present (Grype v0.50+ emits this
    ///    for the catalogued ecosystems; the field is normalized for
    ///    namespaced npm scopes, Maven group/artifact, etc.).
    /// 2. Synthesized from the Grype `artifact.type` token and the
    ///    `(name, version)` pair when the PURL field is absent (legacy
    ///    Grype builds, exotic ecosystems).
    /// 3. `None` when neither path produces a syntactically valid PURL.
    ///
    /// Returns an empty Vec when the report has no matches, which is the
    /// expected output for clean artifacts and preserves the pre-#1273
    /// behaviour of [`ScanOutput::findings_only`] for that case.
    fn convert_packages(report: &GrypeReport) -> Vec<RawPackage> {
        let mut seen: std::collections::HashSet<(String, Option<String>)> =
            std::collections::HashSet::new();
        let mut packages = Vec::new();
        for m in &report.matches {
            if m.artifact.name.is_empty() {
                continue;
            }
            let version_opt = if m.artifact.version.is_empty() {
                None
            } else {
                Some(m.artifact.version.clone())
            };
            let key = (m.artifact.name.clone(), version_opt.clone());
            if !seen.insert(key) {
                continue;
            }
            let purl = grype_artifact_purl(&m.artifact);
            let license = grype_artifact_license(&m.artifact);
            packages.push(RawPackage {
                name: m.artifact.name.clone(),
                version: version_opt,
                purl,
                license,
                // Grype does not name the lockfile/manifest the match came
                // from in a stable field; leaving source_target None mirrors
                // the convention used for image-mode Trivy rows that lack a
                // per-result target string.
                source_target: m.artifact.artifact_type.clone(),
            });
        }
        packages
    }
}

/// Cheap structural check for a `CVE-YYYY-N` identifier. Case-insensitive on
/// the `CVE` prefix; the suffix must be 4+ digits per NVD numbering. Mirrors
/// the validation in the sbom handler (`is_valid_cve_id`) so the alias chosen
/// here is one the CVE-history endpoint will also accept. (#1375 / B15)
fn is_cve_id(id: &str) -> bool {
    let mut parts = id.trim().split('-');
    match parts.next() {
        Some(p) if p.eq_ignore_ascii_case("CVE") => {}
        _ => return false,
    }
    let year = match parts.next() {
        Some(y) => y,
        None => return false,
    };
    let number = match parts.next() {
        Some(n) => n,
        None => return false,
    };
    if parts.next().is_some() {
        return false;
    }
    if year.len() != 4 || !year.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    number.len() >= 4 && number.bytes().all(|b| b.is_ascii_digit())
}

/// Choose the canonical vulnerability id for a finding's `cve_id` field.
///
/// If the primary id is already a `CVE-` id we keep it. Otherwise (the common
/// case for npm/RubyGems advisories where Grype's primary id is a GHSA) we
/// look through `relatedVulnerabilities` for the first NVD CVE id and prefer
/// it, so the well-known CVE identifier is surfaced. If no CVE alias exists we
/// fall back to the primary id unchanged (e.g. a pure GHSA advisory with no
/// assigned CVE). (#1375 / B15)
fn canonical_cve_id(primary_id: &str, related: &[GrypeRelatedVulnerability]) -> String {
    if is_cve_id(primary_id) {
        return primary_id.to_string();
    }
    related
        .iter()
        .map(|r| r.id.as_str())
        .find(|id| is_cve_id(id))
        .map(|id| id.to_string())
        .unwrap_or_else(|| primary_id.to_string())
}

/// Resolve a PURL string for a Grype-matched artifact (#1273).
///
/// Prefers Grype's own `artifact.purl` when it passes the same syntactic
/// validation Trivy PURLs go through ([`validate_trivy_purl`]). Falls back to
/// synthesizing `pkg:<type>/<name>@<version>` from the Grype `artifact.type`
/// token. Returns `None` when neither path produces a valid PURL.
fn grype_artifact_purl(artifact: &GrypeArtifact) -> Option<String> {
    if let Some(raw) = artifact.purl.as_deref() {
        if let Some(valid) = validate_trivy_purl(raw) {
            return Some(valid);
        }
    }
    let purl_type = grype_type_to_purl_type(artifact.artifact_type.as_deref()?)?;
    if artifact.name.is_empty() || artifact.version.is_empty() {
        return None;
    }
    let synthesized = format!("pkg:{}/{}@{}", purl_type, artifact.name, artifact.version);
    validate_trivy_purl(&synthesized)
}

/// Reduce a Grype `licenses` array to a SPDX-safe joined expression.
/// Mirrors the Trivy-side [`crate::services::scanner_service::sanitize_trivy_licenses`]
/// pipeline: each input term passes through the SPDX whitelist so a hostile
/// metadata field cannot smuggle a non-standard identifier into the SBOM.
fn grype_artifact_license(artifact: &GrypeArtifact) -> Option<String> {
    let licenses = artifact.licenses.as_ref()?;
    let terms: Vec<String> = licenses
        .iter()
        .filter_map(|l| {
            l.spdx_expression
                .as_deref()
                .or(l.value.as_deref())
                .map(str::to_string)
        })
        .collect();
    crate::services::scanner_service::sanitize_trivy_licenses(&terms)
}

/// Map a Grype `artifact.type` token to its PURL `type` segment.
///
/// Grype's package types are documented at
/// <https://github.com/anchore/syft/blob/main/syft/pkg/type.go> and follow a
/// stable enumeration: `npm`, `python`, `gem`, `java-archive`, `go-module`,
/// `rust-crate`, `apk`, `deb`, `rpm`, `dotnet`, `php-composer`, etc.
///
/// Returns `None` for unknown types so the caller drops the PURL field rather
/// than minting `pkg:unknown/...` strings that downstream tooling will reject.
/// This mirrors the conservative posture of
/// [`crate::services::scanner_service::format_to_purl_type`] which falls back
/// to `"generic"`, but for inventory rows that already have a name+version we
/// prefer a missing PURL to a wrong-namespace one.
fn grype_type_to_purl_type(grype_type: &str) -> Option<&'static str> {
    match grype_type.to_lowercase().as_str() {
        "npm" => Some("npm"),
        "python" => Some("pypi"),
        "gem" => Some("gem"),
        "java-archive" | "jenkins-plugin" => Some("maven"),
        "go-module" | "go-mod" => Some("golang"),
        "rust-crate" => Some("cargo"),
        "apk" => Some("apk"),
        "deb" => Some("deb"),
        "rpm" => Some("rpm"),
        "dotnet" => Some("nuget"),
        "php-composer" | "composer" => Some("composer"),
        "conan" => Some("conan"),
        "hex" => Some("hex"),
        "dart-pub" => Some("pub"),
        "swift" => Some("swift"),
        "cocoapods" => Some("cocoapods"),
        "hackage" => Some("hackage"),
        _ => None,
    }
}

#[async_trait]
impl Scanner for GrypeScanner {
    fn name(&self) -> &str {
        "grype"
    }

    fn scan_type(&self) -> &str {
        "grype"
    }

    /// Grype is the CVE-authoritative engine for the inline proxy scan path.
    /// It is bundled in the runtime image and stays fail-closed (#2167): its
    /// successful completion is what makes a `clean` verdict trustworthy, so
    /// [`ScannerService::scan_content`] must treat a Grype error/timeout as
    /// inconclusive rather than letting a supplementary scanner's trivial
    /// success mask it (#2954).
    fn is_cve_authoritative(&self) -> bool {
        true
    }

    fn is_installed(&self) -> bool {
        self.binary.is_some()
    }

    /// Grype handles both filesystem-style artifacts (npm tarballs, PyPI
    /// wheels, lockfiles) via `dir:` mode and OCI / Docker images via
    /// `registry:` mode (#1160). The only artifacts we explicitly reject
    /// are OCI manifests at paths we cannot reconstruct a registry ref
    /// from; everything else is fair game.
    fn is_applicable(&self, artifact: &Artifact) -> bool {
        if is_oci_image_artifact(artifact) {
            // Only route OCI artifacts to Grype if we can derive a registry
            // image ref from the artifact path. Without a valid ref Grype's
            // registry mode has nothing to pull, and falling through to dir
            // mode would resurrect the #966 "0 findings on manifest JSON"
            // bug. Better to skip Grype for malformed OCI paths.
            // Applicability gates on the PATH only: there is no manifest body
            // at gate time, so pass None (→ passthrough). A malformed index
            // body must never flip an artifact applicable→not-applicable and
            // skip the scan (#1971).
            return Self::build_registry_image_ref(artifact, None).is_some();
        }
        true
    }

    fn is_applicable_for_target(&self, target: &ScanTarget<'_>) -> bool {
        let artifact = target.artifact;
        if target_is_oci_manifest(target) {
            // Production OCI applicability is repository-aware: stored
            // artifact paths omit the routing key, so Grype must validate that
            // a ref can be built with the owning repository key restored.
            // Path-only applicability: no manifest body at gate time (#1971).
            //
            // when the orchestrator supplies the manifest body, also
            // require the body to classify as a real container image so a
            // Helm-OCI chart / cosign sig / SBOM / WASM module (which all share
            // the image manifest mediaType but would fail in `scan` as an
            // unsupported layer) is rejected as not-applicable up front rather
            // than failing the scan.
            return crate::services::scanner_service::oci_target_is_scannable_image(target)
                && Self::oci_registry_target(artifact, target, None).is_some();
        }
        // Any other file. Not `is_applicable`: it has only the path and the
        // content type, and refuses a file that merely looks like a manifest.
        true
    }

    /// Probe `grype --version` once and cache the parsed version string,
    /// composed with the CVE-DB build date from `grype db status` (#3287),
    /// e.g. `grype-0.83.0+db-2026-08-10`. Grype ships vulnerability-database
    /// updates daily while the CLI version changes rarely; folding the DB
    /// build into the token makes `verdict_is_fresh` invalidate a cached proxy
    /// verdict when the DATABASE moves — as its own doc comment has always
    /// claimed — instead of only when the binary is upgraded. A missing or
    /// unparseable CLI probe still returns `None`.
    ///
    /// The CLI version and the DB build date are cached separately. A failed
    /// `grype db status` probe (it times out under load) keeps the last date
    /// this process saw, and is retried after `VERSION_CACHE_MISS_TTL`. It
    /// used to degrade the whole token to the bare CLI version for the full
    /// hour: that token never equals a stored `grype-X+db-DATE`, so every
    /// cached proxy verdict read as stale and each pull re-scanned (inline,
    /// on a `fail_closed` repository). Only a process that never got a date
    /// still reports the bare CLI token, and for at most the miss TTL.
    async fn version(&self) -> Option<String> {
        let binary = self.probe_binary()?;
        let cli = cached_cli_version(&self.cached_version, || async {
            let raw = capture_cli_version(&binary, &["--version"]).await?;
            format_grype_version(&raw)
        })
        .await?;
        let probed = self
            .cached_db_build
            .get(async {
                crate::services::scanner_service::capture_cli_output_with_env(
                    &binary,
                    &["db", "status"],
                    &grype_db_env(),
                )
                .await
            })
            .await;
        let db_build = remember_db_build(&self.last_db_build, probed);
        Some(crate::services::scanner_service::compose_scanner_version(
            cli, db_build,
        ))
    }

    /// Vulnerability-database provenance from `grype db status` (#3014):
    /// `grype-db-<schema>` built at the DB's `built` timestamp. Probes the
    /// JSON form first and falls back to the text form for grype releases
    /// that predate `-o json`. `None` when no valid DB is installed.
    async fn vuln_db(&self) -> Option<crate::models::security::VulnDbProvenance> {
        let binary = self.probe_binary()?;
        use crate::services::scanner_service::capture_cli_output_with_timeout;

        self.cached_db_status
            .get(async {
                let env = grype_db_env();
                match capture_cli_output_with_timeout(
                    &binary,
                    &["db", "status", "-o", "json"],
                    GRYPE_DB_STATUS_TIMEOUT,
                    &env,
                )
                .await
                {
                    Some(json) => Some(json),
                    None => {
                        capture_cli_output_with_timeout(
                            &binary,
                            &["db", "status"],
                            GRYPE_DB_STATUS_TIMEOUT,
                            &env,
                        )
                        .await
                    }
                }
            })
            .await
    }

    async fn scan(
        &self,
        artifact: &Artifact,
        _metadata: Option<&ArtifactMetadata>,
        content: &Bytes,
    ) -> Result<ScanOutput> {
        self.installed_binary()?;
        info!(
            "Starting Grype scan for artifact: {} ({})",
            artifact.name, artifact.id
        );

        // #1160: route OCI / Docker image artifacts through `grype registry:`
        // against artifact-keeper's own OCI endpoint. The dir-mode path below
        // would see only the manifest JSON and return 0 findings (the #966
        // regression). `is_applicable` already filtered out OCI paths Grype
        // cannot build a ref for.
        if is_oci_manifest(artifact, None, Some(content)) {
            // #1971: pass the in-hand manifest body so a multi-arch image index
            // is resolved to a concrete scannable child digest before grype
            // sees it (otherwise grype's default platform pick can catalog zero
            // packages → empty SBOM).
            let image_ref =
                Self::build_registry_image_ref(artifact, Some(content)).ok_or_else(|| {
                    AppError::Internal(
                        "Grype OCI scan: failed to reconstruct registry image ref \
                     (is_applicable should have rejected this artifact)"
                            .to_string(),
                    )
                })?;
            // Legacy keyless path: no owning repository key, anonymous pull.
            return self.scan_oci_registry_ref(artifact, image_ref, None).await;
        }

        self.scan_file_pinned(artifact, content, None).await
    }

    async fn scan_target(
        &self,
        target: &ScanTarget<'_>,
        metadata: Option<&ArtifactMetadata>,
        content: &Bytes,
    ) -> Result<ScanOutput> {
        self.installed_binary()?;
        self.scan_target_inner(target, metadata, content).await
    }
}

impl GrypeScanner {
    /// Filesystem-artifact scan with an optional inline-proxy component PIN
    /// (#3003). The pin is materialized into the scan workspace so Grype has
    /// a gradeable component for the artifact being served, and the resulting
    /// catalog is surfaced on [`ScanOutput::cataloged`] so the caller can tell
    /// "clean" apart from "nothing was assessed".
    async fn scan_file_pinned(
        &self,
        artifact: &Artifact,
        content: &Bytes,
        pin: Option<&crate::services::scanner_service::ExpectedComponent>,
    ) -> Result<ScanOutput> {
        let mut workspace =
            ScanWorkspace::prepare_pinned(&self.scan_workspace, None, artifact, content, pin)
                .await?;

        let run = match self.run_grype_dir_with_catalog(&mut workspace).await {
            Ok(run) => run,
            Err(e) => {
                return Err(fail_scan("Grype scan", artifact, &e, Some(&mut workspace)).await);
            }
        };

        let cataloged = run.cataloged;
        let findings = Self::convert_findings(&run.report);
        let (packages, truncated) =
            merge_inventory(run.inventory, Self::convert_packages(&run.report));
        // Grype opens a Java archive itself, so the raw file is a real scan.
        let scan_completeness = if workspace.archive_unread() && !is_java_archive(&artifact.path) {
            crate::services::scanner_service::ScanCompleteness::ArchiveUnread
        } else {
            completeness_for(truncated)
        };

        info!(
            "Grype scan complete for {}: {} vulnerabilities, {} components, {} cataloged",
            artifact.name,
            findings.len(),
            packages.len(),
            cataloged.as_ref().map_or(0, |c| c.len()),
        );

        workspace.cleanup().await;

        // #1273: Grype's default JSON does not enumerate *every* installed
        // package the way Trivy's `--list-all-pkgs` does, but it does name
        // every CVE-matched artifact in the `matches[].artifact` block.
        // Persisting those as scan_packages rows means an artifact whose
        // only inventory signal is Grype (Trivy missed a transitive
        // node_module, or the ecosystem has no Trivy parser at all) still
        // produces an SBOM whose `components` list includes the vulnerable
        // package — the bug reported in #1273. The empty-packages Vec
        // returned for clean artifacts (no matches) preserves the original
        // findings-only semantic, with `extract_dependencies_for_artifact`
        // falling through to Trivy's inventory.
        let mut output = ScanOutput {
            findings,
            packages,
            scan_completeness,
            cataloged,
            vuln_db: None,
        };
        // #5236: what grype reported for an Alpine subpackage pin's synthetic
        // origin record belongs to the subpackage.
        crate::services::scanner_service::fold_apk_origin_record(&mut output, pin);
        Ok(output)
    }

    async fn scan_target_inner(
        &self,
        target: &ScanTarget<'_>,
        metadata: Option<&ArtifactMetadata>,
        content: &Bytes,
    ) -> Result<ScanOutput> {
        let artifact = target.artifact;
        if target_is_oci_manifest(target) {
            if let Some(output) = self.scan_oci_layout_dir(artifact, target, content).await? {
                return Ok(output);
            }

            // #1971: thread the in-hand manifest body for index→child resolution.
            let image_ref =
                Self::oci_registry_target(artifact, target, Some(content)).ok_or_else(|| {
                    AppError::Internal(
                        "Grype OCI scan: failed to reconstruct repository-qualified registry image ref \
                     (is_applicable_for_target should have rejected this artifact)"
                            .to_string(),
                    )
                })?;
            // Repository-aware path: mint a pull token scoped to this repo.
            return self
                .scan_oci_registry_ref(artifact, image_ref, Some(target.repository_key))
                .await;
        }

        // Filesystem artifact: carry the inline-proxy pin (if any) so the
        // served component is actually cataloged and graded (#3003).
        let _ = metadata;
        self.scan_file_pinned(artifact, content, target.expected_component)
            .await
    }
}

/// Test-only: the token the grype scanner hands its registry client for a
/// pull of `repo_key`, via the production minting path (GHSA-6cjp-mm5w-47wx).
#[cfg(test)]
impl GrypeScanner {
    pub(crate) fn test_registry_token(&self, repo_key: &str) -> Option<String> {
        self.registry_auth_env_for_repo(Some(repo_key))
            .into_iter()
            .find(|(k, _)| *k == "GRYPE_REGISTRY_AUTH_TOKEN")
            .map(|(_, v)| v)
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::scanner_service::test_helpers::make_test_artifact;

    impl<T> GrypeDbStatusCache<T> {
        async fn age_by(&self, duration: Duration) {
            self.entry.lock().await.as_mut().unwrap().checked_at -= duration;
        }
    }

    #[tokio::test]
    async fn test_grype_db_status_reuses_provenance_until_import_6937() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vulnerability.db");
        tokio::fs::write(&path, b"old database").await.unwrap();
        let cache = GrypeDbStatusCache::new(parse_grype_db_status);
        let probe = |schema| {
            let path = &path;
            async move {
                Some(
                    serde_json::json!({"schemaVersion": schema, "path": path, "valid": true})
                        .to_string(),
                )
            }
        };
        let initial = cache.get(probe("v6.0.1")).await.unwrap();
        assert_eq!(initial.version, "grype-db-v6.0.1");

        // Confirm the newly discovered path with a second, stable probe.
        cache.age_by(VERSION_CACHE_MISS_TTL).await;
        assert_eq!(cache.get(probe("v6.0.1")).await.as_ref(), Some(&initial));

        // Once confirmed, an unchanged file outlives the refresh interval.
        cache.age_by(GRYPE_DB_STATUS_TTL).await;
        let warm = cache
            .get(async { panic!("unchanged database must not be checked again") })
            .await;
        assert_eq!(warm, Some(initial));

        let replacement = dir.path().join("import.db");
        tokio::fs::write(&replacement, b"new database data")
            .await
            .unwrap();
        tokio::fs::rename(replacement, &path).await.unwrap();
        let imported = cache.get(probe("v6.0.2")).await.unwrap();
        assert_eq!(imported.version, "grype-db-v6.0.2");

        tokio::fs::remove_file(path).await.unwrap();
        assert!(cache.get(async { None }).await.is_none());
    }

    #[tokio::test]
    async fn grype_db_build_rechecks_prebuilt_imports_during_path_discovery() {
        let dir = tempfile::tempdir().unwrap();
        let cache = GrypeDbStatusCache::new(format_grype_db_build);
        for name in ["first.db", "different.db"] {
            let path = dir.path().join(name);
            let replacement = dir.path().join("import.db");
            std::fs::write(&path, "old").unwrap();
            std::fs::write(&replacement, "new").unwrap();
            let status = |day| {
                Some(format!(
                    "Path: {}\nBuilt: 2026-12-{day}T01:31:31Z",
                    path.display()
                ))
            };
            let initial = cache
                .get(async {
                    // Grype read the old DB, but our first stat sees its replacement.
                    let old = status(11);
                    std::fs::rename(&replacement, &path).unwrap();
                    old
                })
                .await;
            assert_eq!(initial.as_deref(), Some("2026-12-11"));
            cache.age_by(VERSION_CACHE_MISS_TTL).await;
            let confirmed = cache.get(async { status(12) }).await;
            assert_eq!(confirmed.as_deref(), Some("2026-12-12"));
            std::fs::remove_file(path).unwrap();
        }
    }

    #[tokio::test]
    async fn test_grype_db_status_without_path_expires_6937() {
        let cache = GrypeDbStatusCache::new(parse_grype_db_status);
        let probe = |schema| async move { Some(format!("Schema: {schema}\nStatus: valid")) };
        let initial = cache.get(probe("5")).await.unwrap();
        assert_eq!(initial.version, "grype-db-v5");
        cache.age_by(GRYPE_DB_STATUS_TTL).await;
        let refreshed = cache.get(probe("6")).await.unwrap();
        assert_eq!(refreshed.version, "grype-db-v6");
    }

    fn make_artifact(name: &str, content_type: &str) -> Artifact {
        make_test_artifact(name, content_type, &format!("test/{}", name))
    }

    /// #3003: the catalog side channel. Grype's `json` report only names
    /// CVE-MATCHED artifacts, so the FULL catalog comes from its cyclonedx
    /// BOM: `library` components are gradeable identities, `file` components
    /// (the lockfile that produced them) are not.
    #[test]
    fn test_parse_cyclonedx_catalog() {
        let bom = br#"{
            "components": [
                {"type": "library", "name": "lodash", "version": "4.17.11"},
                {"type": "file", "name": "/scan/package-lock.json"},
                {"type": "library", "name": "isarray", "version": "2.0.5"},
                {"type": "library", "name": "no-version"}
            ]
        }"#;
        let catalog = parse_cyclonedx_catalog(bom).expect("a BOM with components parses");
        assert_eq!(
            catalog,
            vec![
                CatalogedComponent {
                    name: "lodash".into(),
                    version: "4.17.11".into()
                },
                CatalogedComponent {
                    name: "isarray".into(),
                    version: "2.0.5".into()
                },
            ],
            "only versioned `library` components are gradeable identities"
        );

        // The load-bearing distinction: an engine that cataloged NOTHING is
        // `Some(empty)` (a fail-closed condition), while unusable BOM BYTES
        // are `None` (no signal — keep prior behavior).
        assert_eq!(
            parse_cyclonedx_catalog(br#"{"components": []}"#),
            Some(vec![])
        );
        // Components present but none of them a `library` (the xz .tar.bz2
        // case from #4094: one `file`/`application` component, real
        // findings) is still an empty CATALOG, not an absent signal.
        assert_eq!(
            parse_cyclonedx_catalog(
                br#"{"components": [{"type": "file", "name": "/scan/xz-5.4.5.tar.bz2"}]}"#
            ),
            Some(vec![])
        );
        assert!(parse_cyclonedx_catalog(b"not json").is_none());
        // A `components` key that is not an array is malformed, not empty.
        assert!(parse_cyclonedx_catalog(br#"{"components": "nope"}"#).is_none());
    }

    /// #4094, verified against grype 0.118 on the deployed backend image:
    /// when grype catalogs LITERALLY nothing (the canonical case is any
    /// `.conda` package), syft's cyclonedx-json presenter OMITS the
    /// `components` key entirely — the BOM carries only `$schema`,
    /// `bomFormat`, `metadata`, `serialNumber`, `specVersion` and `version`.
    /// A VALID grype-produced BOM with no `components` key must therefore
    /// parse as `Some(vec![])` ("the engine ran and cataloged nothing"),
    /// not `None`; otherwise the never-cataloged case the empty-catalog
    /// fail-closed path (#4036) exists for is still recorded 'complete'.
    #[test]
    fn test_parse_cyclonedx_catalog_missing_components_key_is_empty_catalog() {
        // Trimmed real shape of a grype 0.118 BOM for a zero-catalog target.
        let bom = br#"{
            "$schema": "http://cyclonedx.org/schema/bom-1.5.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.5",
            "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
            "version": 1,
            "metadata": {
                "timestamp": "2026-09-21T00:00:00Z",
                "tools": [{"name": "syft", "version": "1.38.0"}],
                "component": {
                    "bom-ref": "af63bd4c8601b7f1",
                    "type": "file",
                    "name": "/scan/pkg.conda"
                }
            }
        }"#;
        assert_eq!(
            parse_cyclonedx_catalog(bom),
            Some(vec![]),
            "a valid grype BOM without a components key is an EMPTY catalog, \
             not an absent signal (#4094)"
        );
        // The minimal case, previously asserted as `None` under the old
        // contract.
        assert_eq!(
            parse_cyclonedx_catalog(br#"{"bomFormat":"CycloneDX"}"#),
            Some(vec![])
        );
    }

    /// A BOM in the shape grype 0.113.0 actually emits, trimmed from a real
    /// `postgres:16-alpine` scan (49 libraries, 1 application, 1
    /// operating-system, 561 file entries) and a real `python-dateutil` wheel
    /// scan.
    fn real_shape_bom() -> &'static [u8] {
        br#"{
            "bomFormat": "CycloneDX",
            "components": [
                {
                    "type": "library",
                    "name": "python-dateutil",
                    "version": "2.9.0.post0",
                    "purl": "pkg:pypi/python-dateutil@2.9.0.post0",
                    "licenses": [{"license": {"name": "Dual License"}}],
                    "properties": [
                        {"name": "syft:package:foundBy", "value": "python-installed-package-cataloger"},
                        {"name": "syft:package:type", "value": "python"}
                    ]
                },
                {
                    "type": "library",
                    "name": "busybox",
                    "version": "1.37.0-r31",
                    "purl": "pkg:apk/alpine/busybox@1.37.0-r31",
                    "licenses": [{"license": {"id": "GPL-2.0-only"}}],
                    "properties": [{"name": "syft:package:type", "value": "apk"}]
                },
                {
                    "type": "library",
                    "name": "dual-licensed",
                    "version": "1.0",
                    "licenses": [{"expression": "MIT OR Apache-2.0"}]
                },
                {
                    "type": "file",
                    "name": "/var/lib/artifact-keeper/scan/9f3/idna/core.py"
                },
                {
                    "type": "file",
                    "name": "/var/lib/artifact-keeper/scan/9f3/idna-3.10.dist-info/METADATA"
                },
                {
                    "type": "application",
                    "name": "postgresql",
                    "version": "16.14",
                    "purl": "pkg:generic/postgresql@16.14"
                },
                {"type": "operating-system", "name": "alpine", "version": "3.24.1"},
                {"type": "library", "name": "", "version": "9.9"},
                {"type": "library", "name": "no-version-still-a-component"}
            ]
        }"#
    }

    /// The inventory half of the fix. Grype's json report names only
    /// CVE-MATCHED artifacts, so the SBOM has to come from the BOM's catalogue.
    #[test]
    fn test_parse_cyclonedx_packages_extracts_the_full_catalog() {
        let packages = parse_cyclonedx_packages(real_shape_bom()).expect("BOM parses");
        let names: Vec<&str> = packages.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "python-dateutil",
                "busybox",
                "dual-licensed",
                "postgresql",
                "alpine",
                "no-version-still-a-component",
            ],
            "library, application and operating-system are packages; file is not"
        );

        let dateutil = &packages[0];
        assert_eq!(dateutil.version.as_deref(), Some("2.9.0.post0"));
        assert_eq!(
            dateutil.purl.as_deref(),
            Some("pkg:pypi/python-dateutil@2.9.0.post0")
        );
        // A non-SPDX license arrives under `name`, not `id`; reading only `id`
        // would silently drop it.
        assert_eq!(dateutil.license.as_deref(), Some("Dual License"));
        assert_eq!(dateutil.source_target.as_deref(), Some("python"));
        assert_eq!(packages[1].license.as_deref(), Some("GPL-2.0-only"));
        assert_eq!(packages[2].license.as_deref(), Some("MIT OR Apache-2.0"));
        // An unversioned component is still a component; only the empty name
        // is dropped.
        assert_eq!(packages[5].version, None);
    }

    // #6458: Grype 0.121.3 emits the simple id first and the compound
    // declaration as a name. A clean package has no matches[].artifact.
    #[test]
    fn grype_inventory_keeps_conjunctive_licenses_6458() {
        use crate::services::spdx_licenses::{license_standing, LicenseStanding};

        let catalog = parse_cyclonedx_packages(
            br#"{"components":[{
                "type":"library","name":"dtf/joined","version":"1.0.0",
                "purl":"pkg:composer/dtf/joined@1.0.0",
                "licenses":[{"license":{"id":"ISC"}},{"license":{"name":"MIT AND PSF-2.0"}}]
            }]}"#,
        );
        let (packages, truncated) = merge_inventory(catalog, vec![]);
        assert!(!truncated);
        assert_eq!(packages.len(), 1);
        let license = packages[0].license.as_deref().unwrap();
        assert_eq!(license, "ISC AND MIT AND LicenseRef-PSF-2.0");
        assert_eq!(
            license_standing(license, &["MIT".into()], &[]),
            LicenseStanding::Denied
        );
    }

    #[test]
    fn cyclonedx_license_lists_6458() {
        use serde_json::json;

        let isc = json!({"license":{"id":"ISC"}});
        let mit = json!({"license":{"id":"MIT"}});
        let compound = json!({"license":{"name":"MIT AND PSF-2.0"}});
        let exception = json!({"expression":"Apache-2.0 WITH LLVM-exception"});
        let choice = json!({"expression":"MIT OR Apache-2.0"});
        let free = json!({"license":{"name":"Public Domain"}});
        for (licenses, expected) in [
            (json!([compound, isc]), "MIT AND PSF-2.0"),
            (json!([mit, isc]), "MIT AND ISC"),
            (
                json!([mit, exception]),
                "MIT AND Apache-2.0 WITH LLVM-exception",
            ),
            (json!([mit, mit]), "MIT"),
            (json!([mit, isc, mit]), "MIT AND ISC"),
            (json!([isc, choice]), "ISC"),
            (
                json!([isc, {"license":{"name":"LicenseRef-Custom"}}]),
                "ISC AND LicenseRef-Custom",
            ),
            (
                json!([null, compound, {"license":{"id":""}}]),
                "MIT AND PSF-2.0",
            ),
            (
                json!([isc, {"license":{"name":"DocumentRef-a:LicenseRef-X"}}]),
                "ISC AND DocumentRef-a:LicenseRef-X",
            ),
            (json!([choice, isc]), "MIT OR Apache-2.0"),
            (json!([free, isc]), "Public Domain"),
        ] {
            assert_eq!(
                cyclonedx_license(&json!({"licenses": licenses})).as_deref(),
                Some(expected),
                "{licenses}"
            );
        }
        assert_eq!(cyclonedx_license(&json!({})), None);
        assert_eq!(cyclonedx_license(&json!({"licenses":[null, {}]})), None);
    }

    #[test]
    fn cyclonedx_preserves_visible_operands_and_policy_precedence_6458() {
        use crate::services::spdx_licenses::{license_standing, LicenseStanding};
        use serde_json::json;

        // Grype can emit two names when the first expression contains
        // an unknown identifier. Extending it would bypass an exact deny.
        for first in [
            "MIT AND CustomLicense",
            "Apache-2.0 WITH Custom-exception",
            "MIT AND PSF-2.0",
            "MIT AND LicenseRef-Custom",
        ] {
            let component = json!({"licenses":[
                {"license":{"name":first}}, {"license":{"name":"Zlib AND ISC"}}
            ]});
            let visible = cyclonedx_license(&component).unwrap();
            let exact = [first.to_owned()];
            assert_eq!(
                license_standing(&visible, &exact, &[]),
                LicenseStanding::Denied
            );
            assert_eq!(
                license_standing(&visible, &[], &exact),
                LicenseStanding::Accepted
            );
            assert_eq!(visible, first);
        }

        for first in ["MIT", "LicenseRef-Custom"] {
            let component = json!({"licenses":[
                {"license":{"name":first}}, {"license":{"id":"ISC"}}
            ]});
            let joined = cyclonedx_license(&component).unwrap();
            assert_eq!(joined, format!("{first} AND ISC"));
            let deny = [first.to_owned()];
            for value in [first, joined.as_str()] {
                assert_eq!(license_standing(value, &deny, &[]), LicenseStanding::Denied);
            }

            // Exact whole-expression rules take precedence over operand rules.
            let exact = std::slice::from_ref(&joined);
            assert_eq!(
                license_standing(&joined, exact, exact),
                LicenseStanding::Denied
            );
            assert_eq!(
                license_standing(&joined, &deny, exact),
                LicenseStanding::Accepted
            );
            assert_eq!(
                license_standing(&joined, &[], &[first.to_owned()]),
                LicenseStanding::Unlisted
            );
        }
    }

    #[test]
    fn cyclonedx_join_preserves_normalized_reference_denials() {
        use crate::services::spdx_licenses::{license_standing, LicenseStanding};
        use serde_json::json;

        let denied = ["LicenseRef-Custom".to_owned()];
        for first in [
            "LicenseRef-Custom.txt",
            "LicenseRef-Custom.html",
            "LicenseRef-Custom-",
        ] {
            let component = json!({"licenses":[
                {"license":{"name":first}}, {"license":{"id":"MIT"}}
            ]});
            let joined = cyclonedx_license(&component).unwrap();
            assert_eq!(joined, format!("{first} AND MIT"));
            for value in [first, joined.as_str()] {
                assert_eq!(
                    license_standing(value, &denied, &[]),
                    LicenseStanding::Denied,
                    "{value}"
                );
            }
            assert_eq!(
                license_standing(&joined, &["LicenseRef-Other".into()], &[]),
                LicenseStanding::Accepted
            );
        }
    }

    #[test]
    fn cyclonedx_join_preserves_document_reference_denials() {
        use crate::services::spdx_licenses::{license_standing, LicenseStanding};
        use serde_json::json;

        let reference = "DocumentRef-a:LicenseRef-X";
        let component = json!({"licenses":[
            {"license":{"name":reference}}, {"license":{"id":"MIT"}}
        ]});
        let joined = cyclonedx_license(&component).unwrap();
        assert_eq!(joined, "DocumentRef-a:LicenseRef-X AND MIT");
        for denied in [reference, "LicenseRef-X"] {
            let rule = [denied.to_owned()];
            for value in [reference, joined.as_str()] {
                assert_eq!(license_standing(value, &rule, &[]), LicenseStanding::Denied);
            }
        }
        assert_eq!(
            license_standing(&joined, &["DocumentRef-b:LicenseRef-X".into()], &[]),
            LicenseStanding::Accepted
        );
    }

    #[test]
    fn cyclonedx_unsupported_entries_do_not_discard_known_terms_6458() {
        use crate::services::spdx_licenses::{license_standing, LicenseStanding};
        use serde_json::json;

        let isc = json!({"license":{"id":"ISC"}});
        let mit = json!({"license":{"id":"MIT"}});
        for other in [
            json!({"license":{"name":"Public Domain"}}),
            json!({"expression":"MIT OR Apache-2.0"}),
            json!({"license":{"name":"LicenseRef-"}}),
        ] {
            for licenses in [json!([isc, mit, other]), json!([isc, other, mit])] {
                let joined = cyclonedx_license(&json!({"licenses": licenses})).unwrap();
                assert_eq!(joined, "ISC AND MIT", "{licenses}");
                assert_eq!(
                    license_standing(&joined, &["MIT".into()], &[]),
                    LicenseStanding::Denied
                );
            }
        }
    }

    /// Syft names every catalogued FILE as a component whose `name` is its
    /// absolute path inside our scan workspace. Publishing those would bury
    /// the real components and leak the server's filesystem layout to anyone
    /// who can read the SBOM.
    #[test]
    fn test_parse_cyclonedx_packages_never_leaks_workspace_paths() {
        let packages = parse_cyclonedx_packages(real_shape_bom()).expect("BOM parses");
        for p in &packages {
            assert!(
                !p.name.starts_with('/') && !p.name.contains("/scan/"),
                "a filesystem path reached the SBOM inventory: {:?}",
                p
            );
        }
        // The type allowlist is what enforces it -- a denylist of `file` would
        // re-leak the day syft adds another path-shaped component type.
        assert!(!CYCLONEDX_PACKAGE_TYPES.contains(&"file"));
    }

    #[test]
    fn test_parse_cyclonedx_packages_absent_signal_vs_empty_catalog() {
        // Deliberately NOT the #4094 parse_cyclonedx_catalog contract: the
        // INVENTORY side keeps treating a missing `components` key as "no
        // signal" (fall back to match-derived rows) rather than "cataloged
        // nothing" — a zero-catalog target must not publish an authoritative
        // empty SBOM. None is "no signal", Some(empty) is "cataloged nothing".
        assert_eq!(
            parse_cyclonedx_packages(br#"{"components": []}"#),
            Some(vec![])
        );
        assert!(parse_cyclonedx_packages(b"not json").is_none());
        assert!(parse_cyclonedx_packages(br#"{"bomFormat":"CycloneDX"}"#).is_none());
    }

    fn pkg(name: &str, version: Option<&str>, license: Option<&str>) -> RawPackage {
        RawPackage {
            name: name.to_string(),
            version: version.map(str::to_string),
            purl: None,
            license: license.map(str::to_string),
            source_target: None,
        }
    }

    /// THE headline case, and the reason this work exists: a CLEAN artifact
    /// has zero matches, so the match-derived inventory is empty and no SBOM
    /// is produced at all. The catalogue supplies the components instead.
    #[test]
    fn test_clean_artifact_still_gets_a_component_inventory() {
        let catalog = parse_cyclonedx_packages(real_shape_bom()).expect("BOM parses");
        let matched: Vec<RawPackage> = Vec::new(); // a clean scan
        let (inventory, truncated) = merge_inventory(Some(catalog), matched);
        assert!(!truncated);
        assert_eq!(
            inventory.len(),
            6,
            "a clean artifact must still report its components"
        );
        assert!(inventory.iter().any(|p| p.name == "python-dateutil"));
    }

    /// The match-derived row wins a collision, so every row today's code
    /// produces survives unchanged and the catalogue can only add to it.
    #[test]
    fn test_merge_inventory_prefers_the_matched_row_and_adds_the_rest() {
        let matched = vec![
            pkg("busybox", Some("1.37.0-r31"), Some("from-grype-match")),
            pkg("only-matched", Some("1.0"), None),
        ];
        let catalog = vec![
            pkg("busybox", Some("1.37.0-r31"), Some("from-catalog")),
            pkg("only-cataloged", Some("2.0"), None),
            // Same name, DIFFERENT version: a distinct component, not a dup.
            pkg("busybox", Some("1.38.0"), None),
        ];
        let (merged, _) = merge_inventory(Some(catalog), matched);
        let names: Vec<&str> = merged.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["busybox", "only-matched", "only-cataloged", "busybox"]
        );
        assert_eq!(
            merged[0].license.as_deref(),
            Some("from-grype-match"),
            "the matched row must win, so no existing SBOM row changes"
        );
        assert_eq!(merged[3].version.as_deref(), Some("1.38.0"));
    }

    /// The matched set used to bound the inventory implicitly (it is limited by
    /// the vulnerability database). A full catalogue has no such bound, and a
    /// hostile artifact can manufacture components. Cap it, mark the scan
    /// partial rather than presenting a truncated list as complete, and never
    /// drop a CVE-matched row to make room.
    #[test]
    fn test_merge_inventory_caps_a_hostile_catalog_and_reports_partial() {
        let matched = vec![pkg("log4j-core", Some("2.14.1"), None)];
        let catalog: Vec<RawPackage> = (0..SCAN_INVENTORY_CAP + 500)
            .map(|i| pkg(&format!("manufactured-{i}"), Some("1.0"), None))
            .collect();

        let (merged, truncated) = merge_inventory(Some(catalog), matched);
        assert!(truncated, "an over-cap catalog must report truncation");
        assert_eq!(merged.len(), SCAN_INVENTORY_CAP);
        assert_eq!(
            merged[0].name, "log4j-core",
            "a CVE-matched component must never be evicted by the cap"
        );
        assert_eq!(
            completeness_for(truncated),
            crate::services::scanner_service::ScanCompleteness::Partial,
            "a truncated inventory must not claim to be complete"
        );
        assert_eq!(
            completeness_for(false),
            crate::services::scanner_service::ScanCompleteness::Complete
        );
    }

    /// A missing or unparseable BOM must degrade to exactly today's behaviour,
    /// never fail the scan: blocking correctly with a thin inventory is fine,
    /// failing because SBOM generation broke is not.
    #[test]
    fn test_merge_inventory_without_a_catalog_is_todays_behaviour() {
        let matched = vec![pkg("log4j-core", Some("2.14.1"), None)];
        let (merged, truncated) = merge_inventory(None, matched.clone());
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].name, "log4j-core");
        assert!(!truncated, "no catalog is not a truncated catalog");
        // And a clean scan with no BOM stays empty, as before.
        assert!(merge_inventory(None, Vec::new()).0.is_empty());
    }

    /// The catalog-capturing dir invocation must ask grype for BOTH the json
    /// report and the cyclonedx BOM in ONE run — a second scan would double
    /// the inline budget on every proxy pull.
    #[test]
    fn test_catalog_invocation_is_single_run_dual_output() {
        let src = include_str!("grype_scanner.rs");
        let start = src
            .find("async fn run_grype_with_catalog")
            .expect("run_grype_with_catalog must exist");
        let body = &src[start..start + 2000];
        assert!(
            body.contains("\"-o\",\n                \"json\",") || body.contains("\"json\","),
            "must request the json report"
        );
        assert!(
            body.contains("cyclonedx-json={}"),
            "must request the cyclonedx BOM in the same invocation"
        );
        assert_eq!(
            body.matches("Command::new(self.installed_binary()?)")
                .count(),
            1,
            "exactly one grype subprocess per scan"
        );
    }

    // ---- #3003 round 2: layout descriptor mediaType comes from the BODY ---

    /// The `oci-dir:` descriptor mediaType must be derived from the manifest
    /// body, never from an upstream-supplied header. Grype refuses to parse a
    /// layout whose descriptor is not a manifest type, so a proxy upstream
    /// answering with `application/octet-stream` would make every image scan
    /// inconclusive: 423 for every pull under fail_closed, and — worse —
    /// permanent "serve unscanned + X-AK-Scan: pending" under fail_open.
    #[test]
    fn test_layout_media_type_prefers_body_over_header() {
        let body = br#"{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","config":{},"layers":[]}"#;
        // A junk header must NOT win over the body's own declaration.
        assert_eq!(
            manifest_media_type_from_body(body, "application/octet-stream"),
            "application/vnd.oci.image.manifest.v1+json"
        );
        // Docker schema2 bodies keep their own variant.
        let docker = br#"{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json"}"#;
        assert_eq!(
            manifest_media_type_from_body(docker, ""),
            "application/vnd.docker.distribution.manifest.v2+json"
        );
    }

    #[test]
    fn test_layout_media_type_falls_back_sanely() {
        // No declaration in the body: a PLAUSIBLE header is honoured...
        let bare = br#"{"schemaVersion":2,"config":{},"layers":[]}"#;
        assert_eq!(
            manifest_media_type_from_body(
                bare,
                "application/vnd.docker.distribution.manifest.v2+json"
            ),
            "application/vnd.docker.distribution.manifest.v2+json"
        );
        // ...but a junk header is replaced with the canonical OCI type rather
        // than passed through to produce an unparseable layout.
        for junk in [
            "application/octet-stream",
            "",
            "text/html",
            "application/json",
        ] {
            assert_eq!(
                manifest_media_type_from_body(bare, junk),
                "application/vnd.oci.image.manifest.v1+json",
                "junk header {junk:?} must not reach the layout descriptor"
            );
        }
        // A body declaring a junk mediaType is likewise not trusted.
        let lying = br#"{"schemaVersion":2,"mediaType":"application/octet-stream"}"#;
        assert_eq!(
            manifest_media_type_from_body(lying, "application/octet-stream"),
            "application/vnd.oci.image.manifest.v1+json"
        );
    }

    #[test]
    fn test_is_manifest_media_type() {
        assert!(is_manifest_media_type(
            "application/vnd.oci.image.manifest.v1+json"
        ));
        assert!(is_manifest_media_type(
            "application/vnd.oci.image.index.v1+json"
        ));
        assert!(is_manifest_media_type(
            "application/vnd.docker.distribution.manifest.list.v2+json"
        ));
        assert!(!is_manifest_media_type("application/octet-stream"));
        assert!(!is_manifest_media_type(
            "application/vnd.oci.image.config.v1+json"
        ));
        assert!(!is_manifest_media_type(""));
    }

    // ---- #2093: registry-auth env builder --------------------------------

    use crate::services::scanner_service::test_helpers::{make_scanner_auth, make_scanner_user};

    #[test]
    fn test_grype_registry_auth_env_empty_without_token() {
        // Anonymous pull: no token -> no GRYPE_REGISTRY_AUTH_* env, so grype
        // keeps its prior public-only behavior.
        let env = GrypeScanner::grype_registry_auth_env("host:8080", None);
        assert!(env.is_empty());
    }

    #[test]
    fn test_grype_registry_auth_env_sets_authority_and_token() {
        let env = GrypeScanner::grype_registry_auth_env("host:8080", Some("jwt-abc"));
        let map: std::collections::HashMap<_, _> = env.into_iter().collect();
        assert_eq!(
            map.get("GRYPE_REGISTRY_AUTH_AUTHORITY").map(String::as_str),
            Some("host:8080")
        );
        assert_eq!(
            map.get("GRYPE_REGISTRY_AUTH_TOKEN").map(String::as_str),
            Some("jwt-abc")
        );
        // Plain-HTTP dev/in-cluster registry endpoint.
        assert_eq!(
            map.get("GRYPE_REGISTRY_INSECURE_USE_HTTP")
                .map(String::as_str),
            Some("true")
        );
    }

    // ---- #2167: grype exit-0 fatal-stderr fail-closed --------------------

    #[test]
    fn test_grype_output_indicates_failure_fires_on_fatal_markers() {
        // The exit-0-but-errored signal is on stderr. Each of these is a hard,
        // unrecoverable failure that Grype can emit while still exiting 0.
        for line in [
            "[0000]  WARN unexpected EOF",
            "unexpected EOF",
            "failed to catalog image docker.io/library/evil:latest",
            "unable to load image",
            "failed to determine image source for evil:latest",
            "failed to read image from registry",
            "could not fetch image manifest",
            // Case-insensitivity guard.
            "UNEXPECTED EOF",
            "Failed To Catalog image",
        ] {
            assert!(
                grype_output_indicates_failure(line),
                "expected fatal-marker classifier to FIRE on: {line:?}"
            );
        }
    }

    #[test]
    fn test_grype_output_indicates_failure_no_fire_on_benign_stderr() {
        // Regression guard (highest-risk item in the fix): Grype writes benign
        // progress / DB-load / cataloging lines to stderr BY DESIGN (that is
        // why `run_grype_target` deliberately does not pass `-q`). The
        // classifier MUST NOT fire on any of these, or every scan would start
        // failing closed.
        for line in [
            "",
            "[0000] INFO loaded DB",
            "[0000] INFO cataloging image",
            " ├── ✔ Parsed image",
            " ├── ✔ Cataloged packages       [42 packages]",
            "[0001] INFO vulnerability DB is current",
            "New version of grype is available",
            "Scanning image for vulnerabilities...",
            "loading vulnerability database",
        ] {
            assert!(
                !grype_output_indicates_failure(line),
                "classifier must NOT fire on benign grype stderr: {line:?}"
            );
        }
    }

    #[test]
    fn test_parse_grype_output_exit0_with_fatal_stderr_is_err() {
        // Exit 0 but a fatal `unexpected EOF` on stderr and an empty match set
        // on stdout: this MUST fail closed, not return Ok(empty). An Ok(empty)
        // here would grade a malicious image as clean (#2167).
        let stdout = br#"{"matches":[]}"#;
        let stderr = b"[0000]  WARN unexpected EOF reading layer sha256:deadbeef";
        let result = parse_grype_output(true, "exit status: 0", stdout, stderr);
        assert!(
            result.is_err(),
            "exit-0 with fatal stderr must be Err, got Ok(empty) -> false clean"
        );
    }

    #[test]
    fn test_parse_grype_output_exit0_clean_stderr_is_ok() {
        // Exit 0 with only benign stderr and valid JSON parses to a report.
        let stdout = br#"{"matches":[]}"#;
        let stderr = b"[0000] INFO loaded DB\n[0000] INFO cataloged 12 packages";
        let report = parse_grype_output(true, "exit status: 0", stdout, stderr)
            .expect("benign exit-0 scan must parse to Ok");
        assert!(report.matches.is_empty());
    }

    #[test]
    fn test_parse_grype_output_nonzero_exit_is_err() {
        // Non-zero exit remains a failure regardless of stderr contents.
        let result = parse_grype_output(false, "exit status: 1", b"", b"some error");
        assert!(result.is_err());
    }

    #[test]
    fn test_registry_auth_env_for_repo_empty_without_minter() {
        let scanner = GrypeScanner::new("/tmp/grype-2093-noauth".to_string());
        assert!(scanner
            .registry_auth_env_for_repo(Some("docker-private-a"))
            .is_empty());
    }

    #[tokio::test]
    async fn test_registry_auth_env_for_repo_mints_scoped_token() {
        let auth = make_scanner_auth();
        let scanner = GrypeScanner::new("/tmp/grype-2093-auth".to_string()).with_token_minter(
            auth.clone(),
            make_scanner_user(),
            300,
        );

        // No repo key -> anonymous even with a minter wired.
        assert!(scanner.registry_auth_env_for_repo(None).is_empty());

        let env = scanner.registry_auth_env_for_repo(Some("docker-private-a"));
        let map: std::collections::HashMap<_, _> = env.into_iter().collect();
        let token = map
            .get("GRYPE_REGISTRY_AUTH_TOKEN")
            .expect("scoped pull must inject a token");
        let claims = auth
            .scan_token_claims(token)
            .expect("minted token must be a scan token");
        assert_eq!(claims.scan_pull_repo.as_deref(), Some("docker-private-a"));
    }

    /// Canonical config/layer digests reused by the local-OCI-layout tests.
    const TEST_CONFIG_DIGEST: &str =
        "sha256:ab3fe4defd29ba6231229a4d41440ac8bde8218e85870e53876277faa24b35c4";
    const TEST_LAYER_DIGEST: &str =
        "sha256:3f26bc2dec0b515f1c2818f6e13a8f1da1f88179a008445d4e587233386bff78";
    /// A single-arch image manifest body referencing the two digests above.
    const TEST_IMAGE_MANIFEST: &[u8] = br#"{"schemaVersion":2,"config":{"digest":"sha256:ab3fe4defd29ba6231229a4d41440ac8bde8218e85870e53876277faa24b35c4"},"layers":[{"digest":"sha256:3f26bc2dec0b515f1c2818f6e13a8f1da1f88179a008445d4e587233386bff78"}]}"#;

    /// Insert the `oci_blobs` rows (config + layer) and the `manifest_blob_refs`
    /// edges that link them to `manifest_digest`, scoped to `repo_id`. The
    /// three `#[tokio::test]` layout cases share this setup verbatim; factoring
    /// it keeps the duplicated SQL out of jscpd's reach.
    async fn insert_image_manifest_refs(
        pool: &sqlx::PgPool,
        repo_id: uuid::Uuid,
        manifest_digest: &str,
    ) {
        let config_key = format!("oci-blobs/{TEST_CONFIG_DIGEST}");
        let layer_key = format!("oci-blobs/{TEST_LAYER_DIGEST}");
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) VALUES ($1,$2,$3,$4)",
        )
        .bind(repo_id)
        .bind(TEST_CONFIG_DIGEST)
        .bind(24_i64)
        .bind(&config_key)
        .execute(pool)
        .await
        .expect("insert config blob row");
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) VALUES ($1,$2,$3,$4)",
        )
        .bind(repo_id)
        .bind(TEST_LAYER_DIGEST)
        .bind(11_i64)
        .bind(&layer_key)
        .execute(pool)
        .await
        .expect("insert layer blob row");
        sqlx::query(
            "INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind) VALUES ($1,$2,$3,'config'), ($1,$4,$3,'layer')",
        )
        .bind(manifest_digest)
        .bind(TEST_CONFIG_DIGEST)
        .bind(repo_id)
        .bind(TEST_LAYER_DIGEST)
        .execute(pool)
        .await
        .expect("insert manifest blob refs");
    }

    /// Write the config + layer blob bodies into `storage` under their
    /// `oci-blobs/<digest>` keys (companion to [`insert_image_manifest_refs`]).
    async fn put_image_blob_bodies(storage: &dyn StorageBackend) {
        storage
            .put(
                &format!("oci-blobs/{TEST_CONFIG_DIGEST}"),
                Bytes::from_static(br#"{"architecture":"arm64"}"#),
            )
            .await
            .expect("write config blob");
        storage
            .put(
                &format!("oci-blobs/{TEST_LAYER_DIGEST}"),
                Bytes::from_static(b"layer bytes"),
            )
            .await
            .expect("write layer blob");
    }

    // -----------------------------------------------------------------------
    // is_applicable: #1160. OCI / Docker image manifests now route through
    // `grype registry:` mode against artifact-keeper's own registry, so
    // well-formed OCI paths are applicable. Malformed paths (missing
    // /manifests/ or empty name/ref) remain rejected because we cannot
    // build a registry ref for them and dir-mode would silently regress to
    // 0 findings (the #966 condition).
    // -----------------------------------------------------------------------

    fn grype() -> GrypeScanner {
        GrypeScanner::new("/tmp/grype-applicability-test".to_string())
    }

    /// #2954: Grype is THE CVE-authoritative engine for the inline proxy scan.
    /// If this override were lost, `run_inline_proxy_scanners` would see no
    /// authoritative scanner as applicable and a Grype hard-error could
    /// aggregate to `clean` off a supplementary scanner's trivial success —
    /// serving an unscanned, possibly-vulnerable wheel under fail-closed.
    #[test]
    fn test_grype_is_cve_authoritative() {
        assert!(
            grype().is_cve_authoritative(),
            "GrypeScanner must override Scanner::is_cve_authoritative to true"
        );
    }

    /// Serializes env-var mutation across the parallel tests in this module
    /// so the registry-host probe's `AK_GRYPE_REGISTRY_HOST` /
    /// `PEER_PUBLIC_ENDPOINT` reads stay deterministic. Same pattern as
    /// `ldap_service::ENV_MUTEX`.
    static ENV_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Snapshot of process-wide env vars touched by the registry-ref tests.
    /// Restored on drop so cross-test isolation does not depend on test
    /// authors remembering to clean up after themselves.
    struct EnvGuard {
        grype_host: Option<String>,
        peer_endpoint: Option<String>,
        _lock: std::sync::MutexGuard<'static, ()>,
    }

    impl EnvGuard {
        fn new() -> Self {
            // `lock().unwrap()` is fine here: a poisoned env mutex means a
            // prior test panicked mid-mutation, and surfacing that as a
            // test failure is the desired behavior.
            let lock = ENV_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
            Self::with_lock(lock)
        }

        fn with_lock(lock: std::sync::MutexGuard<'static, ()>) -> Self {
            let grype_host = std::env::var("AK_GRYPE_REGISTRY_HOST").ok();
            let peer_endpoint = std::env::var("PEER_PUBLIC_ENDPOINT").ok();
            std::env::remove_var("AK_GRYPE_REGISTRY_HOST");
            std::env::remove_var("PEER_PUBLIC_ENDPOINT");
            Self {
                grype_host,
                peer_endpoint,
                _lock: lock,
            }
        }

        fn restore_snapshot(&self) {
            match &self.grype_host {
                Some(v) => std::env::set_var("AK_GRYPE_REGISTRY_HOST", v),
                None => std::env::remove_var("AK_GRYPE_REGISTRY_HOST"),
            }
            match &self.peer_endpoint {
                Some(v) => std::env::set_var("PEER_PUBLIC_ENDPOINT", v),
                None => std::env::remove_var("PEER_PUBLIC_ENDPOINT"),
            }
        }
    }

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            self.restore_snapshot();
        }
    }

    #[test]
    fn test_is_applicable_accepts_oci_image_manifest_via_registry_mode() {
        let _env = EnvGuard::new();
        let a = make_test_artifact(
            "nginx",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/library/nginx/manifests/latest",
        );
        assert!(
            grype().is_applicable(&a),
            "Well-formed OCI manifest paths must route to Grype (#1160) so \
             Grype scans the image in registry mode alongside ImageScanner/Trivy"
        );
    }

    #[test]
    fn test_is_applicable_accepts_docker_distribution_manifest() {
        let _env = EnvGuard::new();
        let a = make_test_artifact(
            "redis",
            "application/vnd.docker.distribution.manifest.v2+json",
            "v2/library/redis/manifests/latest",
        );
        assert!(grype().is_applicable(&a));
    }

    #[test]
    fn test_is_applicable_rejects_oci_path_without_manifests_segment() {
        let _env = EnvGuard::new();
        // The OCI predicate is true (path starts with v2/) but there is no
        // /manifests/ segment, so we cannot build a registry ref. Reject
        // rather than fall through to dir-mode which would scan the
        // manifest JSON and report 0 findings (#966).
        let a = make_test_artifact(
            "broken",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/foo/blobs/sha256:deadbeef",
        );
        assert!(!grype().is_applicable(&a));
    }

    /// a Helm-OCI chart builds a valid registry ref (so the path gate
    /// passes) but is not a container image. With the manifest body in the
    /// target, GrypeScanner must reject it as not-applicable rather than
    /// failing later in `scan` on the unsupported Helm layer.
    #[test]
    fn test_is_applicable_for_target_rejects_helm_oci_chart() {
        let _env = EnvGuard::new();
        let artifact = make_test_artifact(
            "demochart",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/demochart/manifests/0.1.0",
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
        assert!(
            !grype().is_applicable_for_target(&target),
            "a Helm-OCI chart must be not-applicable for Grype"
        );
    }

    /// Regression guard: a real OCI image with a container config in the
    /// body stays applicable for Grype registry-mode scanning.
    #[test]
    fn test_is_applicable_for_target_accepts_real_oci_image_with_body() {
        let _env = EnvGuard::new();
        let artifact = make_test_artifact(
            "nginx",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/library/nginx/manifests/latest",
        );
        let image_body: &[u8] = br#"{"schemaVersion":2,
          "config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:cfg","size":7},
          "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:l1","size":9}]}"#;
        let target = ScanTarget {
            artifact: &artifact,
            repository_key: "docker-repo1",
            repository_type: "local",
            db: None,
            storage: None,
            manifest_body: Some(image_body),
            expected_component: None,
            require_nonempty_catalog: false,
            repository_format: None,
        };
        assert!(grype().is_applicable_for_target(&target));
    }

    #[test]
    fn test_build_registry_image_ref_basic_path() {
        let _env = EnvGuard::new();
        let a = make_test_artifact(
            "nginx",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/library/nginx/manifests/latest",
        );
        let r = GrypeScanner::build_registry_image_ref_for_repo(&a, "docker-local", "local", None)
            .expect("ref must build");
        assert_eq!(r, "localhost:8080/docker-local/library/nginx:latest");
    }

    #[test]
    fn test_build_registry_image_ref_legacy_helper_is_path_only() {
        let _env = EnvGuard::new();
        let a = make_test_artifact(
            "nginx",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/library/nginx/manifests/latest",
        );
        let r = GrypeScanner::build_registry_image_ref(&a, None).expect("ref must build");
        assert_eq!(
            r, "localhost:8080/library/nginx:latest",
            "legacy callers without ScanTarget context still get the old path-only ref; production uses build_registry_image_ref_for_repo"
        );
    }

    /// Regression test for issue #1483. Digest-pinned OCI artifacts must
    /// use `@` between the qualified name and the `sha256:...` digest, not
    /// `:`. Every `docker buildx push` writes two such digest-referenced
    /// manifests (platform + attestation), so this is the common case for
    /// image scans. With the bug present, Grype rejects every digest scan
    /// with "could not parse reference".
    #[test]
    fn test_build_registry_image_ref_digest_uses_at_separator() {
        let _env = EnvGuard::new();
        let a = make_test_artifact(
            "platform-manifest",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/org/app/manifests/sha256:cf4501fe4ed427dfc7c81f68be661271ffd164bb2e774caf0e3aa8eac775eb6b",
        );
        let r = GrypeScanner::build_registry_image_ref_for_repo(&a, "oci-prod", "local", None)
            .expect("ref must build");
        assert_eq!(
            r,
            "localhost:8080/oci-prod/org/app@sha256:cf4501fe4ed427dfc7c81f68be661271ffd164bb2e774caf0e3aa8eac775eb6b"
        );
        // Defensive: the bad form (`name:sha256:...`) must never reappear.
        assert!(
            !r.contains("org/app:sha256:"),
            "digest ref must not use ':' between name and digest: {}",
            r
        );
    }

    #[test]
    fn test_build_registry_image_ref_uses_explicit_override() {
        let _env = EnvGuard::new();
        std::env::set_var(
            "AK_GRYPE_REGISTRY_HOST",
            "https://registry.example.com:5000",
        );
        let a = make_test_artifact(
            "redis",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/library/redis/manifests/7.2",
        );
        let r = GrypeScanner::build_registry_image_ref_for_repo(&a, "docker-local", "local", None)
            .expect("ref must build");
        // Scheme stripped, trailing slashes trimmed.
        assert_eq!(
            r,
            "registry.example.com:5000/docker-local/library/redis:7.2"
        );
    }

    #[test]
    fn test_build_registry_image_ref_falls_back_to_peer_public_endpoint() {
        let _env = EnvGuard::new();
        std::env::set_var("PEER_PUBLIC_ENDPOINT", "http://ak.svc.cluster.local:8080/");
        let a = make_test_artifact(
            "alpine",
            "application/vnd.docker.distribution.manifest.v2+json",
            "v2/library/alpine/manifests/3.19",
        );
        let r =
            GrypeScanner::build_registry_image_ref_for_repo(&a, "docker-mirror", "remote", None)
                .expect("ref must build");
        assert_eq!(
            r,
            "ak.svc.cluster.local:8080/docker-mirror/library/alpine:3.19"
        );
    }

    #[test]
    fn test_build_registry_image_ref_strips_embedded_credentials() {
        let _env = EnvGuard::new();
        // Operator misconfigures PEER_PUBLIC_ENDPOINT with HTTP basic creds.
        // Stripping them avoids leaking the secret into Grype's JSON report
        // `target` field on error, and avoids confusing Grype's parser
        // (auth comes from ~/.docker/config.json, not the URL).
        std::env::set_var(
            "PEER_PUBLIC_ENDPOINT",
            "https://svcuser:hunter2@registry.example.com:5000",
        );
        let a = make_test_artifact(
            "x",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/library/nginx/manifests/latest",
        );
        let r = GrypeScanner::build_registry_image_ref_for_repo(&a, "docker-local", "local", None)
            .expect("ref must build");
        assert!(
            !r.contains("hunter2") && !r.contains("svcuser"),
            "credentials must not appear in the registry image ref: {}",
            r
        );
        assert_eq!(
            r,
            "registry.example.com:5000/docker-local/library/nginx:latest"
        );
    }

    #[test]
    fn test_build_registry_image_ref_internal_path_omits_repo_external_ref_includes_it() {
        let _env = EnvGuard::new();
        let a = make_test_artifact(
            "nginx",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/library/nginx/manifests/latest",
        );
        assert!(
            !a.path.contains("docker-local"),
            "stored OCI artifact paths are repository-internal and intentionally omit the repo key"
        );

        let r = GrypeScanner::build_registry_image_ref_for_repo(&a, "docker-local", "local", None)
            .expect("ref must build");
        assert_eq!(r, "localhost:8080/docker-local/library/nginx:latest");
    }

    #[test]
    fn test_build_registry_image_ref_prepends_mirror_repo_key_explicitly() {
        let _env = EnvGuard::new();
        let a = make_test_artifact(
            "alpine",
            "application/vnd.docker.distribution.manifest.v2+json",
            "v2/library/alpine/manifests/3.19",
        );
        let r = GrypeScanner::build_registry_image_ref_for_repo(&a, "docker-cache", "remote", None)
            .expect("ref must build");
        assert_eq!(r, "localhost:8080/docker-cache/library/alpine:3.19");
    }

    #[test]
    fn test_build_registry_image_ref_repo_key_collision_is_not_deduped() {
        let _env = EnvGuard::new();
        let a = make_test_artifact(
            "nginx",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/library/nginx/manifests/latest",
        );
        let r = GrypeScanner::build_registry_image_ref_for_repo(&a, "library", "local", None)
            .expect("ref must build");
        assert_eq!(r, "localhost:8080/library/library/nginx:latest");
    }

    #[test]
    fn test_build_registry_image_ref_rejects_malformed_paths() {
        let _env = EnvGuard::new();
        for path in [
            "v2/foo/blobs/sha256:abc",        // no /manifests/
            "v2//manifests/latest",           // empty name
            "v2/library/nginx/manifests/",    // empty reference
            "library/nginx/manifests/latest", // no v2/ prefix
        ] {
            let a = make_test_artifact("x", "application/octet-stream", path);
            assert!(
                GrypeScanner::build_registry_image_ref_for_repo(&a, "docker-local", "local", None)
                    .is_none(),
                "malformed path '{}' must not produce a registry ref",
                path
            );
        }
    }

    /// #1971 builder integration: when an image-index body is threaded into
    /// the repo-scoped builder, the ref it produces addresses a concrete child
    /// digest (host/repo/name@sha256:<child>), not the index tag — so grype
    /// enumerates a real image instead of falling back to an empty default
    /// platform pick.
    #[test]
    fn test_build_registry_image_ref_for_repo_resolves_index_to_child_digest() {
        let _env = EnvGuard::new();
        let child = match crate::services::scanner_service::runner_arch() {
            "arm64" => "sha256:2222222222222222222222222222222222222222222222222222222222222222",
            _ => "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        };
        let index_body = r#"{"manifests":[
                 {"digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","platform":{"os":"linux","architecture":"amd64"}},
                 {"digest":"sha256:2222222222222222222222222222222222222222222222222222222222222222","platform":{"os":"linux","architecture":"arm64"}}
               ]}"#;
        let a = make_test_artifact(
            "app",
            "application/vnd.oci.image.index.v1+json",
            "v2/org/app/manifests/latest",
        );
        let r = GrypeScanner::build_registry_image_ref_for_repo(
            &a,
            "oci-prod",
            "local",
            Some(index_body.as_bytes()),
        )
        .expect("ref must build");
        assert_eq!(r, format!("localhost:8080/oci-prod/org/app@{}", child));
        assert!(
            !r.ends_with(":latest"),
            "index ref must be resolved to a child digest, not the index tag: {r}"
        );
    }

    /// What grype is asked to scan, with no layers in local storage: the
    /// digest of the stored bytes, whatever the path names, or an index's
    /// child. A registry without that digest fails the scan.
    #[cfg(unix)]
    #[tokio::test]
    async fn grype_is_asked_for_the_stored_bytes_and_not_for_the_path() {
        // Only the path part is compared, so the registry host does not matter.
        let own = "a".repeat(64);
        let other = format!("sha256:{}", "b".repeat(64));
        let child = format!("sha256:{}", "c".repeat(64));
        let image = r#"{"schemaVersion":2,"config":{
            "mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:cfg","size":7},
            "layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip",
                       "digest":"sha256:l1","size":9}]}"#
            .to_string();
        let index = format!(
            r#"{{"schemaVersion":2,"manifests":[{{"digest":"{child}",
                "platform":{{"os":"linux","architecture":"amd64"}}}}]}}"#
        );
        let dir = tempfile::tempdir().expect("tempdir");
        let asked = dir.path().join("asked");
        let fake = dir.path().join("grype");
        executable(
            &fake,
            &format!(
                "#!/bin/sh\n\
                 case \"$1\" in registry:*) echo \"$1\" >> '{}' ;; *) exit 0 ;; esac\n\
                 echo 'manifest unknown' >&2\n\
                 exit 1\n",
                asked.display()
            ),
        );
        let scanner = GrypeScanner::new(dir.path().to_string_lossy().into_owned())
            .with_binary(Some(fake.clone()));

        for (case, reference, body, wanted) in [
            (
                "another digest",
                other.as_str(),
                &image,
                format!("sha256:{own}"),
            ),
            ("a tag", "1.0", &image, format!("sha256:{own}")),
            ("an index", "1.0", &index, child.clone()),
        ] {
            let mut artifact = make_test_artifact(
                "app",
                "application/vnd.oci.image.manifest.v1+json",
                &format!("v2/app/manifests/{reference}"),
            );
            artifact.checksum_sha256 = own.clone();
            let body = Bytes::from(body.clone());
            let target = ScanTarget {
                artifact: &artifact,
                repository_key: "docker-local",
                repository_type: "local",
                db: None,
                storage: None,
                manifest_body: Some(&body),
                expected_component: None,
                require_nonempty_catalog: false,
                repository_format: Some("docker"),
            };
            let _ = std::fs::remove_file(&asked);
            let result = scanner.scan_target(&target, None, &body).await;
            let asked = std::fs::read_to_string(&asked).expect("grype was asked");
            assert!(
                asked
                    .lines()
                    .all(|line| line.ends_with(&format!("/docker-local/app@{wanted}"))),
                "{case}: {asked}"
            );
            assert!(result.is_err(), "{case}: an unknown digest fails the scan");
        }
    }

    /// Regression test for issue #1903 ("Cannot run Grype OCI scan on images
    /// in docker repo" / `NAME_UNKNOWN`).
    ///
    /// The production scan dispatch (`scan_target` / `is_applicable_for_target`)
    /// must build the OCI `registry:` ref through the repository-scoped
    /// builder so the ref carries the owning repository key. The exact #1903
    /// scenario: an image pushed to docker repo `docker-repo1` is stored at
    /// `v2/sa-backend/manifests/release-1.4.0` (the routing key is stripped on
    /// store). Grype must be pointed at `/v2/docker-repo1/sa-backend/...`
    /// (host/`<repo_key>`/`<image>`:`<tag>`), because `oci_v2::resolve_repo`
    /// splits the first path segment as the repository key. With the bug, the
    /// path-only ref `<host>/sa-backend:release-1.4.0` made Grype request
    /// `/v2/sa-backend/manifests/...`, which the registry rejected with
    /// `NAME_UNKNOWN: repository not found: sa-backend`.
    #[test]
    fn test_scan_dispatch_uses_repo_scoped_ref_for_docker_repo_issue_1903() {
        let _env = EnvGuard::new();
        let artifact = make_test_artifact(
            "sa-backend",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/sa-backend/manifests/release-1.4.0",
        );
        let target = ScanTarget {
            artifact: &artifact,
            repository_key: "docker-repo1",
            repository_type: "local",
            db: None,
            storage: None,
            manifest_body: None,
            expected_component: None,
            require_nonempty_catalog: false,
            repository_format: None,
        };

        // The scan dispatch resolves a routable, repository-scoped ref.
        let dispatched =
            GrypeScanner::oci_registry_target(&artifact, &target, None).expect("ref must build");
        assert_eq!(
            dispatched, "localhost:8080/docker-repo1/sa-backend:release-1.4.0",
            "scan dispatch must thread the owning repository key into the OCI ref"
        );

        // Guard: the ref Grype receives must contain the repo key and must NOT
        // be the path-only form that triggered NAME_UNKNOWN in #1903.
        assert!(
            dispatched.contains("/docker-repo1/sa-backend:"),
            "dispatched ref must be repo-scoped (<repo>/<image>): {dispatched}"
        );
        let path_only = GrypeScanner::build_registry_image_ref(&artifact, None)
            .expect("legacy builder also resolves the path");
        assert_eq!(
            path_only, "localhost:8080/sa-backend:release-1.4.0",
            "sanity: the legacy path-only builder is exactly the broken #1903 ref"
        );
        assert_ne!(
            dispatched, path_only,
            "scan dispatch must NOT fall back to the path-only ref that caused #1903"
        );
    }

    /// Companion to the dispatch test: applicability for a docker-repo OCI
    /// artifact is also computed via the repository-scoped builder, so an
    /// applicable artifact never gets routed to a non-routable scan.
    #[test]
    fn test_is_applicable_for_target_oci_docker_repo_is_repo_scoped_issue_1903() {
        let _env = EnvGuard::new();
        let artifact = make_test_artifact(
            "sa-backend",
            "application/vnd.oci.image.manifest.v1+json",
            "v2/sa-backend/manifests/release-1.4.0",
        );
        let target = ScanTarget {
            artifact: &artifact,
            repository_key: "docker-repo1",
            repository_type: "local",
            db: None,
            storage: None,
            manifest_body: None,
            expected_component: None,
            require_nonempty_catalog: false,
            repository_format: None,
        };
        assert!(
            grype().is_applicable_for_target(&target),
            "an OCI image in a docker repo must be applicable for Grype registry scanning"
        );
        // And the ref applicability validated is the repo-scoped one.
        assert_eq!(
            GrypeScanner::oci_registry_target(&artifact, &target, None),
            GrypeScanner::build_registry_image_ref_for_repo(
                &artifact,
                "docker-repo1",
                "local",
                None
            ),
            "applicability and dispatch must agree on the repo-scoped ref"
        );
    }

    #[test]
    fn test_digest_hex_accepts_only_canonical_sha256() {
        let digest = "sha256:d10bea758e065a0cbf1f2d524b90b30a2ef986bdb4294fe9dbdb5fa59174b068";
        assert_eq!(
            digest_hex(digest).expect("valid digest"),
            "d10bea758e065a0cbf1f2d524b90b30a2ef986bdb4294fe9dbdb5fa59174b068"
        );
        assert!(digest_hex("sha512:abc").is_err());
        assert!(digest_hex("sha256:not-hex").is_err());
    }

    #[tokio::test]
    async fn test_prepare_local_oci_layout_materializes_manifest_and_blobs() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return; // skip cleanly when no DATABASE_URL
        };

        let manifest_hex = "d10bea758e065a0cbf1f2d524b90b30a2ef986bdb4294fe9dbdb5fa59174b068";
        let config_digest = TEST_CONFIG_DIGEST;
        let layer_digest = TEST_LAYER_DIGEST;
        let manifest_digest = format!("sha256:{manifest_hex}");

        put_image_blob_bodies(fx.state.storage.as_ref()).await;
        insert_image_manifest_refs(&fx.pool, fx.repo_id, &manifest_digest).await;

        let mut artifact = make_test_artifact(
            "alpine:3.20",
            "application/vnd.docker.distribution.manifest.v2+json",
            "v2/alpine/manifests/3.20",
        );
        artifact.repository_id = fx.repo_id;
        artifact.checksum_sha256 = manifest_hex.to_string();
        let manifest = Bytes::from_static(TEST_IMAGE_MANIFEST);
        let workspace = fx
            .storage_dir
            .join("grype-layout-test")
            .to_string_lossy()
            .into_owned();
        let scanner = GrypeScanner::new(workspace);
        let target = ScanTarget {
            artifact: &artifact,
            repository_key: "docker-local",
            repository_type: "local",
            db: Some(&fx.pool),
            storage: Some(fx.state.storage.as_ref()),
            manifest_body: None,
            expected_component: None,
            require_nonempty_catalog: false,
            repository_format: None,
        };

        let layout = scanner
            .prepare_local_oci_layout(&artifact, &target, &manifest)
            .await
            .expect("layout materialization should succeed")
            .expect("local blob refs should produce an OCI layout");

        assert!(layout.join("oci-layout").exists());
        assert!(layout.join("index.json").exists());
        assert_eq!(
            tokio::fs::read(layout.join("blobs/sha256").join(manifest_hex))
                .await
                .expect("read manifest"),
            manifest.to_vec()
        );
        assert_eq!(
            tokio::fs::read(
                layout
                    .join("blobs/sha256")
                    .join(config_digest.trim_start_matches("sha256:"))
            )
            .await
            .expect("read config"),
            br#"{"architecture":"arm64"}"#
        );
        assert_eq!(
            tokio::fs::read(
                layout
                    .join("blobs/sha256")
                    .join(layer_digest.trim_start_matches("sha256:"))
            )
            .await
            .expect("read layer"),
            b"layer bytes"
        );

        tokio::fs::remove_dir_all(&layout)
            .await
            .expect("cleanup layout");
        fx.teardown().await;
    }

    /// #2053 follow-up: a multi-arch image **index** artifact has no
    /// `manifest_blob_refs` rows under its own digest, so the local-layout
    /// path must resolve the index to its concrete child-platform manifest
    /// (whose config+layer edges DO exist), materialize the child layout, and
    /// scan locally instead of falling back to the `registry:` path. Before
    /// this fix the index case returned `None` and regressed to the broken
    /// authenticated `registry:` scan (UNAUTHORIZED).
    #[tokio::test]
    async fn test_prepare_local_oci_layout_resolves_index_to_child_layout() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return; // skip cleanly when no DATABASE_URL
        };

        // The child (per-arch) image manifest the index points at. Its digest
        // is what `manifest_blob_refs` is keyed on, NOT the index digest.
        let child_hex = "1111111111111111111111111111111111111111111111111111111111111111";
        let child_digest = format!("sha256:{child_hex}");
        let child_body = Bytes::from_static(TEST_IMAGE_MANIFEST);
        let child_key = format!("oci-manifests/{child_digest}");

        // The index/manifest-list body the artifact itself stores. It carries
        // no blobs of its own — only child references.
        let index_hex = "2222222222222222222222222222222222222222222222222222222222222222";
        let index_body = Bytes::from(format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{child_digest}","platform":{{"os":"linux","architecture":"{arch}"}}}}]}}"#,
            arch = crate::services::scanner_service::runner_arch(),
        ));

        // Child manifest body lives under its oci-manifests/<digest> key; its
        // config+layer blobs and edges are recorded against the CHILD digest.
        fx.state
            .storage
            .put(&child_key, child_body.clone())
            .await
            .expect("write child manifest");
        put_image_blob_bodies(fx.state.storage.as_ref()).await;
        insert_image_manifest_refs(&fx.pool, fx.repo_id, &child_digest).await;

        let mut artifact = make_test_artifact(
            "alpine:3.20",
            "application/vnd.oci.image.index.v1+json",
            "v2/alpine/manifests/3.20",
        );
        artifact.repository_id = fx.repo_id;
        artifact.checksum_sha256 = index_hex.to_string();

        let workspace = fx
            .storage_dir
            .join("grype-layout-index-test")
            .to_string_lossy()
            .into_owned();
        let scanner = GrypeScanner::new(workspace);
        let target = ScanTarget {
            artifact: &artifact,
            repository_key: "docker-local",
            repository_type: "local",
            db: Some(&fx.pool),
            storage: Some(fx.state.storage.as_ref()),
            manifest_body: None,
            expected_component: None,
            require_nonempty_catalog: false,
            repository_format: None,
        };

        let layout = scanner
            .prepare_local_oci_layout(&artifact, &target, &index_body)
            .await
            .expect("index layout materialization should succeed")
            .expect("index should resolve to a local child layout, not registry fallback");

        assert!(layout.join("oci-layout").exists());
        assert!(layout.join("index.json").exists());
        // The materialized manifest blob is the CHILD manifest (by child digest),
        // not the index body.
        assert_eq!(
            tokio::fs::read(layout.join("blobs/sha256").join(child_hex))
                .await
                .expect("read child manifest"),
            child_body.to_vec()
        );
        assert!(
            tokio::fs::metadata(layout.join("blobs/sha256").join(index_hex))
                .await
                .is_err(),
            "index manifest body must not be written as the scannable manifest"
        );
        // index.json points at the child manifest digest, so Grype scans a
        // valid single-platform oci-dir.
        let index_json: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(layout.join("index.json")).await.unwrap())
                .expect("parse layout index.json");
        assert_eq!(
            index_json["manifests"][0]["digest"].as_str(),
            Some(child_digest.as_str())
        );
        // Child config + layer blobs were materialized from the child's edges.
        assert!(layout
            .join("blobs/sha256")
            .join(TEST_CONFIG_DIGEST.trim_start_matches("sha256:"))
            .exists());
        assert!(layout
            .join("blobs/sha256")
            .join(TEST_LAYER_DIGEST.trim_start_matches("sha256:"))
            .exists());

        tokio::fs::remove_dir_all(&layout)
            .await
            .expect("cleanup layout");
        fx.teardown().await;
    }

    #[tokio::test]
    async fn test_prepare_local_oci_layout_returns_none_without_db_context() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let mut artifact = make_test_artifact(
            "alpine:3.20",
            "application/vnd.docker.distribution.manifest.v2+json",
            "v2/alpine/manifests/3.20",
        );
        artifact.repository_id = fx.repo_id;
        artifact.checksum_sha256 =
            "d10bea758e065a0cbf1f2d524b90b30a2ef986bdb4294fe9dbdb5fa59174b068".to_string();
        let scanner = GrypeScanner::new(
            fx.storage_dir
                .join("grype-layout-test-no-db")
                .to_string_lossy()
                .into_owned(),
        );
        let target = ScanTarget {
            artifact: &artifact,
            repository_key: "docker-local",
            repository_type: "local",
            db: None,
            storage: Some(fx.state.storage.as_ref()),
            manifest_body: None,
            expected_component: None,
            require_nonempty_catalog: false,
            repository_format: None,
        };

        let manifest = Bytes::from_static(TEST_IMAGE_MANIFEST);

        assert!(scanner
            .prepare_local_oci_layout(&artifact, &target, &manifest)
            .await
            .expect("layout preparation should not error")
            .is_none());

        fx.teardown().await;
    }

    #[tokio::test]
    async fn test_prepare_local_oci_layout_returns_none_without_storage_context() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };

        let manifest_hex = "d10bea758e065a0cbf1f2d524b90b30a2ef986bdb4294fe9dbdb5fa59174b068";
        let manifest_digest = format!("sha256:{manifest_hex}");

        insert_image_manifest_refs(&fx.pool, fx.repo_id, &manifest_digest).await;

        let mut artifact = make_test_artifact(
            "alpine:3.20",
            "application/vnd.docker.distribution.manifest.v2+json",
            "v2/alpine/manifests/3.20",
        );
        artifact.repository_id = fx.repo_id;
        artifact.checksum_sha256 = manifest_hex.to_string();
        let scanner = GrypeScanner::new(
            fx.storage_dir
                .join("grype-layout-test-no-storage")
                .to_string_lossy()
                .into_owned(),
        );
        let target = ScanTarget {
            artifact: &artifact,
            repository_key: "docker-local",
            repository_type: "local",
            db: Some(&fx.pool),
            storage: None,
            manifest_body: None,
            expected_component: None,
            require_nonempty_catalog: false,
            repository_format: None,
        };
        let manifest = Bytes::from_static(TEST_IMAGE_MANIFEST);

        assert!(scanner
            .prepare_local_oci_layout(&artifact, &target, &manifest)
            .await
            .expect("layout preparation should not error")
            .is_none());

        fx.teardown().await;
    }

    #[test]
    fn test_is_applicable_accepts_npm_tarball() {
        // The happy path: Grype's existing fs scan does work on lockfiles,
        // SBOMs, language-pkg targets — keep those routing to Grype.
        let a = make_test_artifact(
            "body-parser-1.20.1.tgz",
            "application/gzip",
            "npm/body-parser/-/body-parser-1.20.1.tgz",
        );
        assert!(grype().is_applicable(&a));
    }

    #[test]
    fn test_is_applicable_accepts_pypi_wheel() {
        let a = make_test_artifact(
            "requests-2.31.0.whl",
            "application/zip",
            "pypi/requests/2.31.0/requests-2.31.0-py3-none-any.whl",
        );
        assert!(grype().is_applicable(&a));
    }

    #[test]
    fn test_convert_findings_basic() {
        let report = GrypeReport {
            matches: vec![GrypeMatch {
                vulnerability: GrypeVulnerability {
                    id: "CVE-2023-99999".to_string(),
                    severity: "Critical".to_string(),
                    description: Some("A critical vulnerability".to_string()),
                    fix: Some(GrypeFix {
                        versions: vec!["2.0.0".to_string()],
                        state: Some("fixed".to_string()),
                    }),
                    urls: Some(vec![
                        "https://nvd.nist.gov/vuln/detail/CVE-2023-99999".to_string()
                    ]),
                },
                artifact: GrypeArtifact {
                    name: "vulnerable-pkg".to_string(),
                    version: "1.0.0".to_string(),
                    artifact_type: Some("python".to_string()),
                    purl: None,
                    licenses: None,
                },
                related_vulnerabilities: vec![],
            }],
        };

        let findings = GrypeScanner::convert_findings(&report);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Critical);
        assert_eq!(findings[0].cve_id, Some("CVE-2023-99999".to_string()));
        assert_eq!(findings[0].fixed_version, Some("2.0.0".to_string()));
        assert_eq!(findings[0].source, Some("grype".to_string()));
        // #1311: affected_component is the bare package name, mirroring the
        // filesystem-scanner contract from #903. The artifact type
        // ("python") used to be appended in parentheses but is now dropped
        // so SBOM / CVE-mapping consumers can join on the raw name.
        assert_eq!(
            findings[0].affected_component,
            Some("vulnerable-pkg".to_string()),
            "affected_component must be the bare package name, not '<name> (<type>)'"
        );
        assert_eq!(findings[0].affected_version, Some("1.0.0".to_string()));
        assert!(findings[0]
            .source_url
            .as_ref()
            .unwrap()
            .contains("nvd.nist.gov"));
    }

    /// Regression test for #1311. Grype's image-scanner code path (via
    /// registry mode #1160) historically wrapped `affected_component` as
    /// `"<name> (<artifact_type>)"`, e.g. `"log4j-core (java-archive)"`.
    /// PR #1150 standardized `scan_findings.affected_component` to the
    /// bare package name across all scanners so SBOM CycloneDX/SPDX output
    /// and the `scan_packages` join-table reconcile entries by raw name.
    /// This test pins the bare-name format on a Grype finding that carries
    /// a non-empty `artifact_type`, the exact shape that produced the bug.
    #[test]
    fn test_convert_findings_emits_bare_package_name_for_typed_artifact() {
        let report = GrypeReport {
            matches: vec![GrypeMatch {
                vulnerability: GrypeVulnerability {
                    id: "CVE-2021-44228".to_string(),
                    severity: "Critical".to_string(),
                    description: None,
                    fix: None,
                    urls: None,
                },
                artifact: GrypeArtifact {
                    name: "log4j-core".to_string(),
                    version: "2.14.1".to_string(),
                    artifact_type: Some("java-archive".to_string()),
                    purl: None,
                    licenses: None,
                },
                related_vulnerabilities: vec![],
            }],
        };

        let findings = GrypeScanner::convert_findings(&report);
        assert_eq!(findings.len(), 1);
        let component = findings[0]
            .affected_component
            .as_ref()
            .expect("affected_component must be populated");
        assert_eq!(
            component, "log4j-core",
            "affected_component must be the bare package name; got {:?} \
             (the legacy '<name> (<type>)' format breaks SBOM and CVE-mapping joins, see #1311)",
            component
        );
        assert!(
            !component.contains('('),
            "affected_component must not contain the artifact-type parenthetical (#1311); got {:?}",
            component
        );
    }

    #[test]
    fn test_convert_findings_no_fix() {
        let report = GrypeReport {
            matches: vec![GrypeMatch {
                vulnerability: GrypeVulnerability {
                    id: "GHSA-abcd-1234-efgh".to_string(),
                    severity: "Medium".to_string(),
                    description: None,
                    fix: None,
                    urls: None,
                },
                artifact: GrypeArtifact {
                    name: "some-lib".to_string(),
                    version: "0.5.0".to_string(),
                    artifact_type: None,
                    purl: None,
                    licenses: None,
                },
                related_vulnerabilities: vec![],
            }],
        };

        let findings = GrypeScanner::convert_findings(&report);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert_eq!(findings[0].fixed_version, None);
        assert_eq!(findings[0].source_url, None);
        assert_eq!(findings[0].description, None);
        // Without artifact_type, component is just the name
        assert_eq!(findings[0].affected_component, Some("some-lib".to_string()));
        // B15: a pure GHSA advisory with no related CVE keeps the GHSA id as
        // its cve_id (we do not invent a CVE; the alias logic only prefers a
        // CVE that grype actually emitted in relatedVulnerabilities).
        assert_eq!(findings[0].cve_id, Some("GHSA-abcd-1234-efgh".to_string()));
    }

    /// B15: Grype reports the lodash 4.17.4 prototype-pollution advisory under
    /// its GHSA id (`GHSA-jf85-cpcp-j695`) with the NVD `CVE-2019-10744` in
    /// `relatedVulnerabilities`. The release-gate `grype-scanner` suite asserts
    /// a finding with `cve_id == "CVE-2019-10744"` is present. Before this fix
    /// `convert_findings` copied the primary GHSA id verbatim, so the CVE the
    /// gate keys on never appeared. This pins the alias preference.
    #[test]
    fn test_convert_findings_prefers_related_cve_over_ghsa() {
        let report = GrypeReport {
            matches: vec![GrypeMatch {
                vulnerability: GrypeVulnerability {
                    id: "GHSA-jf85-cpcp-j695".to_string(),
                    severity: "Critical".to_string(),
                    description: Some("Prototype pollution in lodash".to_string()),
                    fix: Some(GrypeFix {
                        versions: vec!["4.17.12".to_string()],
                        state: Some("fixed".to_string()),
                    }),
                    urls: Some(vec![
                        "https://github.com/advisories/GHSA-jf85-cpcp-j695".to_string()
                    ]),
                },
                artifact: GrypeArtifact {
                    name: "lodash".to_string(),
                    version: "4.17.4".to_string(),
                    artifact_type: Some("npm".to_string()),
                    purl: None,
                    licenses: None,
                },
                related_vulnerabilities: vec![GrypeRelatedVulnerability {
                    id: "CVE-2019-10744".to_string(),
                    namespace: Some("nvd:cpe".to_string()),
                }],
            }],
        };

        let findings = GrypeScanner::convert_findings(&report);
        assert_eq!(findings.len(), 1);
        assert_eq!(
            findings[0].cve_id,
            Some("CVE-2019-10744".to_string()),
            "convert_findings must surface the related NVD CVE id when the \
             primary match id is a GHSA (B15)"
        );
        // The GHSA id is not lost: it stays in the human-readable title.
        assert!(
            findings[0].title.contains("GHSA-jf85-cpcp-j695"),
            "title should retain the GHSA id; got {:?}",
            findings[0].title
        );
        // source attribution unchanged.
        assert_eq!(findings[0].source, Some("grype".to_string()));
    }

    /// B15: when the primary match id is already a CVE, the alias logic is a
    /// no-op even if relatedVulnerabilities also carries CVEs. The primary id
    /// wins so we never silently swap a finding's identity.
    #[test]
    fn test_convert_findings_keeps_primary_cve_id() {
        let report = GrypeReport {
            matches: vec![GrypeMatch {
                vulnerability: GrypeVulnerability {
                    id: "CVE-2021-44228".to_string(),
                    severity: "Critical".to_string(),
                    description: None,
                    fix: None,
                    urls: None,
                },
                artifact: GrypeArtifact {
                    name: "log4j-core".to_string(),
                    version: "2.14.1".to_string(),
                    artifact_type: Some("java-archive".to_string()),
                    purl: None,
                    licenses: None,
                },
                related_vulnerabilities: vec![GrypeRelatedVulnerability {
                    id: "CVE-2021-45046".to_string(),
                    namespace: Some("nvd:cpe".to_string()),
                }],
            }],
        };
        let findings = GrypeScanner::convert_findings(&report);
        assert_eq!(findings[0].cve_id, Some("CVE-2021-44228".to_string()));
    }

    /// B15: a GHSA primary with no CVE alias falls back to the GHSA id rather
    /// than dropping the finding's identifier.
    #[test]
    fn test_canonical_cve_id_fallback_to_primary() {
        assert_eq!(
            canonical_cve_id("GHSA-aaaa-bbbb-cccc", &[]),
            "GHSA-aaaa-bbbb-cccc"
        );
        assert_eq!(
            canonical_cve_id(
                "GHSA-aaaa-bbbb-cccc",
                &[GrypeRelatedVulnerability {
                    id: "GHSA-dddd-eeee-ffff".to_string(),
                    namespace: None,
                }]
            ),
            "GHSA-aaaa-bbbb-cccc",
            "no CVE alias present -> keep primary GHSA id"
        );
    }

    #[test]
    fn test_is_cve_id_recognizes_valid_and_rejects_invalid() {
        assert!(is_cve_id("CVE-2019-10744"));
        assert!(is_cve_id("cve-1999-0001")); // case-insensitive, 4-digit suffix
        assert!(is_cve_id("CVE-2024-123456")); // 6-digit suffix
        assert!(!is_cve_id("GHSA-jf85-cpcp-j695"));
        assert!(!is_cve_id("CVE-2019-1")); // sub-4-digit suffix
        assert!(!is_cve_id("CVE-201-10744")); // 3-digit year
        assert!(!is_cve_id("not-a-cve"));
        assert!(!is_cve_id("CVE-2019-10744-extra")); // stray suffix
    }

    /// B15: grype JSON with a `relatedVulnerabilities` block deserializes the
    /// alias ids and the GHSA->CVE mapping fires.
    ///
    /// CRITICAL: this fixture mirrors grype's REAL output shape, where
    /// `relatedVulnerabilities` is a TOP-LEVEL field of the match object (a
    /// sibling of `vulnerability` and `artifact`). Verified against grype
    /// v0.112.0 for lodash 4.17.4. An earlier version of this test nested the
    /// array inside `vulnerability`, which matched the (buggy) struct shape
    /// and made the test pass while real scans produced GHSA ids -- the exact
    /// B15 gate failure. Keep this fixture faithful to grype's wire format.
    #[test]
    fn test_grype_report_deserializes_related_vulnerabilities() {
        let json = r#"{
            "matches": [{
                "vulnerability": {
                    "id": "GHSA-jf85-cpcp-j695",
                    "severity": "High"
                },
                "relatedVulnerabilities": [
                    {"id": "CVE-2019-10744", "namespace": "nvd:cpe"}
                ],
                "artifact": {"name": "lodash", "version": "4.17.4", "type": "npm"}
            }]
        }"#;
        let report: GrypeReport = serde_json::from_str(json).unwrap();
        let related = &report.matches[0].related_vulnerabilities;
        assert_eq!(
            related.len(),
            1,
            "match-level relatedVulnerabilities must deserialize"
        );
        assert_eq!(related[0].id, "CVE-2019-10744");
        let findings = GrypeScanner::convert_findings(&report);
        assert_eq!(
            findings[0].cve_id,
            Some("CVE-2019-10744".to_string()),
            "GHSA->CVE mapping must fire from match-level relatedVulnerabilities"
        );
    }

    /// B15 regression guard: prove the JSON nesting matters. If a future
    /// change moves `related_vulnerabilities` back inside `GrypeVulnerability`,
    /// real grype output (which carries the array at the MATCH level) would
    /// deserialize to an empty Vec and the mapping would silently regress to
    /// the primary GHSA id. This test pins that the array is read from the
    /// match level by feeding grype's real shape and asserting the CVE wins,
    /// and that an array MISplaced inside `vulnerability` is ignored.
    #[test]
    fn test_related_vulnerabilities_is_read_from_match_level_not_vulnerability() {
        // Correct (real grype) shape: array at match level -> CVE surfaces.
        let correct = r#"{
            "matches": [{
                "vulnerability": {"id": "GHSA-jf85-cpcp-j695", "severity": "High"},
                "relatedVulnerabilities": [{"id": "CVE-2019-10744"}],
                "artifact": {"name": "lodash", "version": "4.17.4", "type": "npm"}
            }]
        }"#;
        let report: GrypeReport = serde_json::from_str(correct).unwrap();
        let findings = GrypeScanner::convert_findings(&report);
        assert_eq!(findings[0].cve_id, Some("CVE-2019-10744".to_string()));

        // Misplaced shape: array nested under vulnerability (the old bug's
        // assumption). The match-level field is absent, so the alias is NOT
        // picked up and the primary GHSA id is kept. This documents why the
        // nesting is load-bearing.
        let misplaced = r#"{
            "matches": [{
                "vulnerability": {
                    "id": "GHSA-jf85-cpcp-j695",
                    "severity": "High",
                    "relatedVulnerabilities": [{"id": "CVE-2019-10744"}]
                },
                "artifact": {"name": "lodash", "version": "4.17.4", "type": "npm"}
            }]
        }"#;
        let report2: GrypeReport = serde_json::from_str(misplaced).unwrap();
        assert!(
            report2.matches[0].related_vulnerabilities.is_empty(),
            "a relatedVulnerabilities array nested under vulnerability must NOT \
             populate the match-level field"
        );
        let findings2 = GrypeScanner::convert_findings(&report2);
        assert_eq!(
            findings2[0].cve_id,
            Some("GHSA-jf85-cpcp-j695".to_string()),
            "with no match-level alias, the primary GHSA id is kept"
        );
    }

    #[test]
    fn test_convert_findings_empty() {
        let report = GrypeReport { matches: vec![] };
        let findings = GrypeScanner::convert_findings(&report);
        assert!(findings.is_empty());
    }

    // -----------------------------------------------------------------------
    // #3294: severity classification through Grype's REAL parse path.
    //
    // Driven with the literal tokens `grype -o json` writes into
    // `.matches[].vulnerability.severity`. Grype's vocabulary is
    // Critical / High / Medium / Low / Negligible / Unknown (anchore/grype
    // `grype/vulnerability/severity.go`); `Negligible` is what the Debian and
    // Ubuntu security trackers assign to CVEs they have triaged as not worth
    // fixing, which is why every Debian-derived base image carries a long tail
    // of them.
    //
    // #3294 was a pure consolidation here; #3306 then distinguished an
    // ungraded `Unknown` (fails closed at High) from an explicitly-triaged
    // `Negligible` (stays at the Info floor on purpose).
    // -----------------------------------------------------------------------

    /// Build a one-match report carrying `severity` verbatim, so the assertion
    /// exercises the adapter's own conversion rather than the classifier alone.
    fn grype_report_with_severity(id: &str, severity: &str) -> GrypeReport {
        GrypeReport {
            matches: vec![GrypeMatch {
                vulnerability: GrypeVulnerability {
                    id: id.to_string(),
                    severity: severity.to_string(),
                    description: None,
                    fix: None,
                    urls: None,
                },
                artifact: GrypeArtifact {
                    name: "openssl".to_string(),
                    version: "3.0.11-1".to_string(),
                    artifact_type: Some("deb".to_string()),
                    purl: None,
                    licenses: None,
                },
                related_vulnerabilities: vec![],
            }],
        }
    }

    #[test]
    fn test_convert_findings_classifies_every_grype_severity_token() {
        // Positive controls first: the four graded tokens must be unchanged.
        for (token, expected) in [
            ("Critical", Severity::Critical),
            ("High", Severity::High),
            ("Medium", Severity::Medium),
            ("Low", Severity::Low),
            // Grype's explicit "distro says don't bother" grade. RECOGNIZED,
            // and stays at the floor on purpose — not a parse miss.
            ("Negligible", Severity::Info),
            // Ungraded. An ungraded match is not a harmless one, so as of
            // #3306 it fails closed at High.
            ("Unknown", Severity::High),
        ] {
            let findings =
                GrypeScanner::convert_findings(&grype_report_with_severity("CVE-2026-1", token));
            assert_eq!(findings.len(), 1);
            assert_eq!(
                findings[0].severity, expected,
                "grype token {token:?} must convert to {expected:?}"
            );
        }
    }

    /// #3306: a severity Grype has never emitted (feed change, forked build,
    /// empty field) is UNGRADED and fails closed at `High`, instead of landing
    /// at the `Info` floor where no severity-aware gate could see it. This is
    /// the deliberate rewrite of the stage-1a pinning test
    /// (`..._is_unchanged_pending_3306`) that guarded the pre-fix behaviour.
    #[test]
    fn test_convert_findings_grype_unrecognized_severity_fails_closed_3306() {
        for token in ["", "Severe", "P1", "Unknown"] {
            let findings =
                GrypeScanner::convert_findings(&grype_report_with_severity("CVE-2026-7", token));
            assert_eq!(
                findings[0].severity,
                Severity::High,
                "unrecognized grype token {token:?} must fail closed at High \
                 (#3306)"
            );
        }

        // Positive controls in the same fixture, so the equalities above
        // cannot be satisfied by a converter that grades everything High:
        // a graded token above AND below High must both survive.
        let graded =
            GrypeScanner::convert_findings(&grype_report_with_severity("CVE-2026-6", "Critical"));
        assert_eq!(graded[0].severity, Severity::Critical);
        let low = GrypeScanner::convert_findings(&grype_report_with_severity("CVE-2026-8", "Low"));
        assert_eq!(low[0].severity, Severity::Low);
    }

    /// Scan failures (workspace creation, missing grype binary) must
    /// propagate as Err, never as Ok(vec![]).
    #[tokio::test]
    async fn test_scan_propagates_errors() {
        let artifact = make_artifact("pkg-1.0.0.tar.gz", "application/gzip");
        let content = Bytes::from_static(b"not a real archive");

        // Impossible workspace path, with a binary so the scan gets that far
        let bad_ws = GrypeScanner::new("/dev/null/impossible-workspace".to_string())
            .with_binary(Some(PathBuf::from("/bin/false")));
        assert!(
            bad_ws.scan(&artifact, None, &content).await.is_err(),
            "scan() must return Err when workspace creation fails"
        );

        // Missing grype binary
        let dir = tempfile::tempdir().unwrap();
        let no_grype =
            GrypeScanner::new(dir.path().to_string_lossy().to_string()).with_binary(None);
        let err = no_grype
            .scan(&artifact, None, &content)
            .await
            .expect_err("scan() must return Err without grype");
        assert!(err.to_string().contains(GRYPE_NOT_INSTALLED), "{err}");
    }

    /// A minimal but REAL Python wheel: a zip carrying a `.dist-info/METADATA`,
    /// which is what syft's installed-package cataloger reads. Built in-process
    /// so the fixture is a few hundred bytes rather than a checked-in binary.
    fn minimal_clean_wheel() -> Bytes {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let mut zip = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default();
            zip.start_file("acme_widget-1.2.3.dist-info/METADATA", opts)
                .unwrap();
            zip.write_all(
                b"Metadata-Version: 2.1\nName: acme-widget\nVersion: 1.2.3\nLicense: MIT\n",
            )
            .unwrap();
            zip.start_file("acme_widget-1.2.3.dist-info/WHEEL", opts)
                .unwrap();
            zip.write_all(b"Wheel-Version: 1.0\n").unwrap();
            zip.start_file("acme_widget/__init__.py", opts).unwrap();
            zip.write_all(b"__version__ = '1.2.3'\n").unwrap();
            zip.finish().unwrap();
        }
        Bytes::from(buf)
    }

    /// END-TO-END against the REAL grype binary, because the whole fix is a
    /// change to how grype is invoked and no mock scanner can catch a wrong
    /// flag. `acme-widget 1.2.3` matches no CVE, so this is exactly the case
    /// that produced ZERO components and therefore no SBOM at all: the
    /// match-derived inventory is empty by construction and every component
    /// here comes from the catalogue.
    ///
    /// Skips when grype is not installed (local runs without the scanner
    /// image); the assertions are meaningless without the binary and this must
    /// not fail a DB-free/scanner-free developer run.
    #[tokio::test]
    async fn e2e_clean_artifact_reports_a_component_inventory() {
        if std::process::Command::new("grype")
            .arg("version")
            .output()
            .is_err()
        {
            eprintln!("grype not installed; skipping the end-to-end catalog test");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let scanner = GrypeScanner::new(dir.path().to_string_lossy().to_string());
        let artifact = make_artifact("acme_widget-1.2.3-py3-none-any.whl", "application/zip");

        let output = match scanner.scan(&artifact, None, &minimal_clean_wheel()).await {
            Ok(output) => output,
            Err(e) => {
                // A grype present but unusable (no vulnerability DB in this
                // environment) must not fail the suite.
                eprintln!("grype present but the scan could not run ({e}); skipping");
                return;
            }
        };

        assert!(
            output.findings.is_empty(),
            "acme-widget 1.2.3 is not a real package and must match no CVE; \
             got {:?}",
            output.findings
        );
        // THE regression this fix exists for.
        assert!(
            !output.packages.is_empty(),
            "a CLEAN artifact must still report its components; an empty \
             inventory here means the catalogue is being discarded again"
        );
        let widget = output
            .packages
            .iter()
            .find(|p| p.name == "acme-widget")
            .unwrap_or_else(|| panic!("acme-widget missing from {:?}", output.packages));
        assert_eq!(widget.version.as_deref(), Some("1.2.3"));
        assert_eq!(widget.purl.as_deref(), Some("pkg:pypi/acme-widget@1.2.3"));
        assert_eq!(widget.license.as_deref(), Some("MIT"));

        // The workspace path must not have leaked in as a component: syft
        // catalogues every file it reads, named by absolute path.
        for p in &output.packages {
            assert!(
                !p.name.starts_with('/'),
                "a filesystem path reached the inventory: {:?}",
                p
            );
        }
    }

    /// #5236, END-TO-END against the REAL grype binary: an Alpine subpackage
    /// pin (`libcurl`, origin `curl`) is graded against its origin's NVD CPE
    /// matches. With the one-record installed db grype 0.121.3 matched
    /// nothing for `libcurl 8.14.1-r4` (its only CPE is `libcurl:libcurl`,
    /// which the origin rewrite turns into `curl:curl`, not NVD's
    /// `haxx:curl`) and 40 advisories for `curl`. Every finding names the
    /// served package, and the synthetic origin record is in neither the
    /// inventory nor the catalog.
    ///
    /// Skips when grype is not installed or has no vulnerability database,
    /// like the other end-to-end tests here.
    #[tokio::test]
    async fn e2e_alpine_subpackage_is_graded_with_its_origin_cpes_5236() {
        use crate::services::scanner_service::{
            ComponentEcosystem, ExpectedComponent, OsPackageContext, OsRelease,
        };
        if std::process::Command::new("grype")
            .arg("version")
            .output()
            .is_err()
        {
            eprintln!("grype not installed; skipping the Alpine subpackage test");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let scanner = GrypeScanner::new(dir.path().to_string_lossy().to_string());
        let artifact = make_artifact("libcurl-8.14.1-r4.apk", "application/octet-stream");
        let pin = ExpectedComponent::os_package(
            ComponentEcosystem::Alpine,
            "libcurl",
            "8.14.1-r4",
            OsPackageContext {
                release: OsRelease::new("alpine", "3.22").expect("alpine 3.22"),
                arch: "x86_64".to_string(),
                source: Some("curl".to_string()),
            },
        )
        .expect("pin");
        let content = Bytes::from_static(b"\x1f\x8b(apk body)");

        let output = match scanner
            .scan_file_pinned(&artifact, &content, Some(&pin))
            .await
        {
            Ok(output) => output,
            Err(e) => {
                eprintln!("grype present but the scan could not run ({e}); skipping");
                return;
            }
        };

        let cpe_cves: std::collections::BTreeSet<&str> = output
            .findings
            .iter()
            .filter_map(|f| f.cve_id.as_deref())
            .collect();
        assert!(
            cpe_cves.len() >= 10,
            "libcurl 8.14.1-r4 must be graded against curl's NVD advisories; got {:?}",
            output.findings
        );
        for f in &output.findings {
            assert_eq!(
                f.affected_component.as_deref(),
                Some("libcurl"),
                "a finding against the synthetic origin record names the served package: {f:?}"
            );
        }
        assert!(
            output.packages.iter().all(|p| p.name != "curl"),
            "the synthetic origin record is not inventory: {:?}",
            output.packages
        );
        let cataloged = output.cataloged.expect("grype reports its catalog");
        assert!(
            cataloged.iter().any(|c| c.name == "libcurl"),
            "{cataloged:?}"
        );
        assert!(cataloged.iter().all(|c| c.name != "curl"), "{cataloged:?}");
    }

    /// #5262: syft rejects an exclusion that does not start with `./`, `*/`
    /// or `**/`, and the embedded-POM exclusion must stay scoped to build
    /// POMs under `META-INF/maven/`, never `pom.properties`, which is how the
    /// archive and its shaded components are identified.
    #[test]
    fn test_dir_excludes_are_valid_and_scoped_to_embedded_poms_5262() {
        assert_eq!(GRYPE_DIR_EXCLUDES, &["**/META-INF/maven/**/pom.xml"]);
        for pattern in GRYPE_DIR_EXCLUDES {
            assert!(
                ["./", "*/", "**/"].iter().any(|p| pattern.starts_with(p)),
                "{pattern} must be root-relative for syft"
            );
            assert!(
                !pattern.contains("pom.properties"),
                "{pattern} must not hide archive identity"
            );
        }
    }

    /// A Maven-plugin-shaped JAR (#5262): its own `pom.properties`, a build
    /// POM declaring `provided` and `test` dependencies, one shaded
    /// component carrying its own `pom.properties`, and one nested JAR.
    fn maven_plugin_jar_with_embedded_pom() -> Bytes {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let mut zip = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default();
            let mut put = |path: &str, body: &str| {
                zip.start_file(path, opts).unwrap();
                zip.write_all(body.as_bytes()).unwrap();
            };
            put("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n");
            put(
                "META-INF/maven/com.acme/acme-maven-plugin/pom.properties",
                "groupId=com.acme\nartifactId=acme-maven-plugin\nversion=1.0.0\n",
            );
            put(
                "META-INF/maven/com.acme/acme-maven-plugin/pom.xml",
                r#"<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.acme</groupId>
  <artifactId>acme-maven-plugin</artifactId>
  <version>1.0.0</version>
  <packaging>maven-plugin</packaging>
  <dependencies>
    <dependency>
      <groupId>org.apache.maven</groupId>
      <artifactId>maven-core</artifactId>
      <version>3.2.5</version>
      <scope>provided</scope>
    </dependency>
    <dependency>
      <groupId>org.apache.maven</groupId>
      <artifactId>maven-compat</artifactId>
      <version>3.2.5</version>
      <scope>test</scope>
    </dependency>
  </dependencies>
</project>
"#,
            );
            put(
                "META-INF/maven/com.google.code.gson/gson/pom.properties",
                "groupId=com.google.code.gson\nartifactId=gson\nversion=2.8.0\n",
            );
            put("com/acme/plugin/Mojo.class", "not real bytecode");
            zip.start_file("lib/commons-text-1.9.jar", opts).unwrap();
            zip.write_all(&nested_jar_with_pom_properties()).unwrap();
            zip.finish().unwrap();
        }
        Bytes::from(buf)
    }

    /// A JAR nested inside the plugin JAR, identified by its own
    /// `pom.properties` only. The exclusion must leave it to the
    /// java-archive cataloger.
    fn nested_jar_with_pom_properties() -> Vec<u8> {
        use std::io::Write;
        let mut buf = Vec::new();
        {
            let mut zip = zip::ZipWriter::new(std::io::Cursor::new(&mut buf));
            let opts: zip::write::FileOptions<'_, '_, ()> = zip::write::FileOptions::default();
            // syft skips a nested archive without a manifest.
            zip.start_file("META-INF/MANIFEST.MF", opts).unwrap();
            zip.write_all(b"Manifest-Version: 1.0\n").unwrap();
            zip.start_file(
                "META-INF/maven/org.apache.commons/commons-text/pom.properties",
                opts,
            )
            .unwrap();
            zip.write_all(b"groupId=org.apache.commons\nartifactId=commons-text\nversion=1.9\n")
                .unwrap();
            zip.finish().unwrap();
        }
        buf
    }

    /// END-TO-END against the REAL grype binary (#5262): the fix is a grype
    /// flag, so only the binary can prove it. The unpacked build POM's
    /// `provided`/`test` declarations must not be cataloged as shipped
    /// components, while the JAR's own identity and its shaded component
    /// still are. Skips only when grype is not installed; probe and scan
    /// failures must fail the test.
    #[tokio::test]
    async fn e2e_maven_embedded_pom_declarations_are_not_cataloged_5262() {
        match std::process::Command::new("grype").arg("version").output() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                eprintln!("grype not installed; skipping the embedded-POM catalog test");
                return;
            }
            Err(e) => panic!("failed to run grype version: {e}"),
            Ok(output) => assert!(
                output.status.success(),
                "grype version failed ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            ),
        }
        let dir = tempfile::tempdir().unwrap();
        let scanner = GrypeScanner::new(dir.path().to_string_lossy().to_string());
        let artifact = make_artifact("acme-maven-plugin-1.0.0.jar", "application/java-archive");

        let output = scanner
            .scan(&artifact, None, &maven_plugin_jar_with_embedded_pom())
            .await
            .expect("Grype must scan the embedded-POM regression fixture successfully");
        let names: Vec<&str> = output.packages.iter().map(|p| p.name.as_str()).collect();

        for declared in ["maven-core", "maven-compat"] {
            assert!(
                !names.contains(&declared),
                "{declared} is only declared in the build POM and must not be \
                 cataloged as shipped; inventory: {names:?}"
            );
            assert!(
                !output.findings.iter().any(|f| f
                    .affected_component
                    .as_deref()
                    .is_some_and(|c| c.contains(declared))),
                "no finding may be raised against POM-only {declared}"
            );
        }
        // Positive controls: excluding the POM must not cost the archive's
        // own identity, its bundled (shaded) component or a nested JAR.
        for shipped in ["acme-maven-plugin", "gson", "commons-text"] {
            assert!(
                names.contains(&shipped),
                "{shipped} is in the archive and must stay cataloged; \
                 inventory: {names:?}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Issue #1465: classify_grype_spawn_error pins the contract that
    // "Grype binary not available" is reserved for the *spawn* NotFound
    // signal. Prior code substring-matched stderr for "not found" / "No
    // such file", which mis-classified any grype runtime error whose log
    // included those phrases (the common case: a registry-mode HTTP 404
    // "manifest not found" against an unreachable image ref) as a missing
    // binary. Operators saw the misleading "binary not available" log on
    // a perfectly-installed grype and patched their Dockerfile in vain.
    // -----------------------------------------------------------------------

    #[test]
    fn test_classify_grype_spawn_error_notfound_maps_to_binary_missing() {
        // The exact std::io::Error::Kind tokio surfaces when execve() fails
        // to resolve the program name on PATH.
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "No such file or directory");
        let app = classify_grype_spawn_error(&io_err);
        let msg = format!("{}", app);
        assert!(
            msg.contains("Grype binary not available"),
            "NotFound spawn errors must surface as the binary-missing diagnostic; got {:?}",
            msg
        );
        // Helpful remediation hint should be present so operators know
        // where to find or install grype.
        assert!(
            msg.contains("PATH") || msg.contains("install"),
            "binary-missing message should hint at remediation; got {:?}",
            msg
        );
    }

    #[test]
    fn test_classify_grype_spawn_error_permission_denied_is_not_binary_missing() {
        // A PermissionDenied error means grype was found on PATH but the
        // process could not exec it (chmod 000, SELinux denial, etc.).
        // The classifier must distinguish this from "binary not available"
        // so the operator does not spend hours hunting for a missing binary
        // when the file is right there but unexecutable.
        let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "permission denied");
        let app = classify_grype_spawn_error(&io_err);
        let msg = format!("{}", app);
        assert!(
            !msg.contains("not available"),
            "non-NotFound spawn errors must NOT be labeled 'binary not available'; got {:?}",
            msg
        );
        assert!(
            msg.contains("Failed to execute Grype") && msg.contains("permission denied"),
            "non-NotFound spawn errors must surface the underlying OS error; got {:?}",
            msg
        );
    }

    /// Regression guard for issue #1465: confirm the source no longer
    /// substring-matches "not found" / "No such file" against grype's
    /// stderr. The misleading classification this guarded against silently
    /// turned every registry-mode 404 (a manifest the registry rejected,
    /// auth failure, etc.) into "Grype binary not available", which is the
    /// exact user-facing symptom on #1465. If a future refactor reintroduces
    /// the heuristic this test catches it at the source level.
    #[test]
    fn test_run_grype_target_does_not_substring_match_stderr_for_binary_check() {
        let src = include_str!("grype_scanner.rs");
        // Locate the run_grype_target function body and inspect only it,
        // so the regression-guard fixture (which intentionally mentions the
        // forbidden phrases below in comments and string literals) does
        // not produce a false positive against the tests module.
        let start = src
            .find("async fn run_grype_target")
            .expect("run_grype_target must exist");
        let after = &src[start..];
        // Function body ends at the next top-level `}` at column 4 in this
        // file. Slice up to the next blank-line + `/// ` doc boundary or
        // function start, whichever comes first; covers the body cheaply.
        let end_rel = after.find("\n    /// ").unwrap_or(after.len().min(8192));
        let body = &after[..end_rel];
        assert!(
            !body.contains("stderr.contains(\"not found\")")
                && !body.contains("stderr.contains(\"No such file\")"),
            "run_grype_target must not substring-match stderr to detect a missing \
             binary (#1465). Use io::ErrorKind::NotFound on the spawn result \
             via classify_grype_spawn_error instead. Offending body: {}",
            body
        );
    }

    #[test]
    fn test_grype_report_deserialization() {
        let json = r#"{
            "matches": [{
                "vulnerability": {
                    "id": "CVE-2021-44228",
                    "severity": "Critical",
                    "description": "Log4Shell",
                    "fix": {
                        "versions": ["2.17.0"],
                        "state": "fixed"
                    },
                    "urls": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"]
                },
                "artifact": {
                    "name": "log4j-core",
                    "version": "2.14.1",
                    "type": "java-archive"
                }
            }]
        }"#;

        let report: GrypeReport = serde_json::from_str(json).unwrap();
        assert_eq!(report.matches.len(), 1);
        assert_eq!(report.matches[0].vulnerability.id, "CVE-2021-44228");
        assert_eq!(report.matches[0].artifact.name, "log4j-core");
    }

    /// `version()` exercises the TTL-backed cached `grype --version` probe.
    /// As with the Trivy version test, we accept either Some or None
    /// depending on whether `grype` is installed on the test host: we only
    /// require that repeated calls return the same value (cache fidelity)
    /// and that any returned token starts with `grype-`.
    #[tokio::test]
    async fn test_version_is_cached_and_deterministic() {
        let scanner = GrypeScanner::new("/tmp/grype-version-cov-test".to_string());
        let v1 = scanner.version().await;
        let v2 = scanner.version().await;
        assert_eq!(v1, v2, "VersionCache must return identical value on repeat");
        if let Some(v) = v1 {
            assert!(
                v.starts_with("grype-"),
                "grype version probe must be normalized to 'grype-<ver>'; got {}",
                v
            );
        }
    }

    /// Drop-restore path when `AK_GRYPE_REGISTRY_HOST` was already set
    /// before the guard ran. The previous tests only exercise the `None`
    /// arm because EnvGuard::new() removes the var before snapshotting; this
    /// test pre-sets the var so the captured snapshot is `Some(...)` and
    /// the guard's Drop must restore it on the `Some(v)` branch. Regression
    /// guard against an EnvGuard refactor that silently lost prior values
    /// and broke env isolation for tests further down the file.
    #[test]
    fn test_env_guard_restores_preexisting_grype_registry_host() {
        let lock = ENV_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
        std::env::set_var("AK_GRYPE_REGISTRY_HOST", "pre-existing.example.com:5000");
        std::env::remove_var("PEER_PUBLIC_ENDPOINT");

        let mut guard = EnvGuard::with_lock(lock);
        // Inside the guard, the snapshotted var has been removed.
        assert!(std::env::var("AK_GRYPE_REGISTRY_HOST").is_err());
        // Mutate it to confirm the guard's restore replaces our value.
        std::env::set_var("AK_GRYPE_REGISTRY_HOST", "scratch.example.com");
        guard.restore_snapshot();

        assert_eq!(
            std::env::var("AK_GRYPE_REGISTRY_HOST").unwrap(),
            "pre-existing.example.com:5000",
            "EnvGuard Drop must restore the original AK_GRYPE_REGISTRY_HOST \
             value when it was set before the guard captured it"
        );

        // Clean up so we do not leak into the rest of the process.
        guard.grype_host = None;
    }

    /// Symmetric test for the second Some-arm in EnvGuard::drop (the
    /// PEER_PUBLIC_ENDPOINT half). Without exercising both arms the
    /// guard's restore behavior is only half-tested.
    #[test]
    fn test_env_guard_restores_preexisting_peer_public_endpoint() {
        let lock = ENV_MUTEX.lock().unwrap_or_else(|p| p.into_inner());
        std::env::set_var("PEER_PUBLIC_ENDPOINT", "http://orig.peer.local:8080/");
        std::env::remove_var("AK_GRYPE_REGISTRY_HOST");

        let mut guard = EnvGuard::with_lock(lock);
        assert!(std::env::var("PEER_PUBLIC_ENDPOINT").is_err());
        std::env::set_var("PEER_PUBLIC_ENDPOINT", "https://scratch.local");
        guard.restore_snapshot();

        assert_eq!(
            std::env::var("PEER_PUBLIC_ENDPOINT").unwrap(),
            "http://orig.peer.local:8080/",
            "EnvGuard Drop must restore the original PEER_PUBLIC_ENDPOINT"
        );

        guard.peer_endpoint = None;
    }

    // -----------------------------------------------------------------------
    // truncate_stream: stderr/stdout payload framing in subprocess error
    // messages. Regression guard for the diagnostic-improvement half of the
    // #1001-followup fix (PR linked to #1002 / commit 23d9743). Without
    // these, an `AppError::Internal` carrying multi-megabyte grype log
    // output could blow up downstream consumers that interpolate the error
    // into a JSON field (audit log, scan_results.error_message column).
    // -----------------------------------------------------------------------

    #[test]
    fn test_truncate_stream_returns_input_when_under_limit() {
        let s = "short message";
        assert_eq!(truncate_stream(s, 4096), "short message");
    }

    #[test]
    fn test_truncate_stream_preserves_tail_when_over_limit() {
        // 100 'a's followed by a distinctive ending. With max=10, only the
        // tail should be kept (the failure reason is the last thing logged).
        let s = format!("{}END", "a".repeat(100));
        let out = truncate_stream(&s, 10);
        assert!(
            out.ends_with("END"),
            "tail must be preserved so the actual failure line survives; got {:?}",
            out
        );
        assert!(
            out.starts_with("…[truncated]"),
            "truncation marker must be present: {:?}",
            out
        );
    }

    #[test]
    fn test_truncate_stream_handles_multibyte_split() {
        // A multibyte UTF-8 char (Greek capital alpha, 2 bytes) repeated
        // enough to force a truncation point in the middle of one. The
        // function must not panic and must produce valid UTF-8.
        let s: String = "\u{0391}".repeat(20); // 40 bytes
        let out = truncate_stream(&s, 15);
        // Result must be valid UTF-8 (String type guarantees this) and the
        // boundary walk must have advanced past any partial multibyte.
        assert!(
            out.is_char_boundary(0) && out.is_char_boundary(out.len()),
            "truncate_stream must not split inside a UTF-8 multibyte sequence"
        );
        assert!(out.contains("[truncated]"));
    }

    /// The fix removes `-q` from the grype invocation so DB-fetch / DB-load
    /// failures surface in stderr. Verifying the *exact* arg vector is the
    /// most direct regression guard against a future refactor that
    /// reintroduces `-q` and silences the next #1001-class failure.
    ///
    /// This test reads the source file rather than instrumenting the
    /// subprocess invocation because `run_grype_target` is private to the
    /// module and the only externally visible behavior here is the args we
    /// pass. Reading the source is acceptable for a single-line invariant.
    #[test]
    fn test_grype_invocation_does_not_pass_quiet_flag() {
        // `run_grype_with_catalog` is now the single place this module spawns
        // grype (`run_grype_target` delegates to it), so its body carries the
        // whole arg vector. Both invocation shapes live here: with a BOM path
        // and, when no writable directory is available, without one.
        let body = grype_spawn_body();
        assert!(
            !body.contains("\"-q\"") && !body.contains("\"--quiet\""),
            "Grype must be invoked WITHOUT -q / --quiet so DB-load and \
             DB-refresh failures appear in stderr. See artifact-keeper#1001 \
             and the followup that traced 'Grype scan failed (exit status: \
             1): ' with an empty stderr slot back to this flag. Offending \
             body: {}",
            body
        );
        assert!(
            body.contains("\"-o\",\n                    \"json\",")
                || body.contains("[scan_arg, \"-o\", \"json\"]"),
            "the findings report must stay `-o json` on stdout: it is the \
             input to parse_grype_output and it drives blocking. Body: {}",
            body
        );
    }

    /// Source of the one function that spawns grype, for the invocation-shape
    /// guards. Bounded at the closing brace so a later function's body cannot
    /// satisfy an assertion about this one.
    fn grype_spawn_body() -> &'static str {
        let src = include_str!("grype_scanner.rs");
        let marker = "async fn run_grype_with_catalog(";
        let start = src
            .find(marker)
            .expect("run_grype_with_catalog must exist: it is the only grype spawn site");
        let rest = &src[start + marker.len()..];
        &rest[..rest.find("\n    }\n").unwrap_or(rest.len())]
    }

    /// The component catalogue must ride the SAME invocation as the findings
    /// report. These scans are inline on the proxy download path under a 30s
    /// budget, so a second `grype` spawn to fetch the BOM would double every
    /// proxy pull's scan cost.
    #[test]
    fn test_grype_requests_cyclonedx_in_the_same_invocation() {
        let body = grype_spawn_body();
        assert!(
            body.contains("cyclonedx-json={}"),
            "the BOM must be requested as a second -o with a `=path` target \
             (two stdout presenters conflict). Body: {}",
            body
        );
        let spawns = include_str!("grype_scanner.rs")
            .matches(concat!(
                "tokio::process::Command::new(",
                "self.installed_binary()?)"
            ))
            .count();
        assert_eq!(
            spawns, 1,
            "grype must be spawned from exactly ONE place, so the report and \
             the BOM cannot drift into two scans of the same artifact"
        );
    }

    /// The grype child must be killed if the caller's `tokio::time::timeout`
    /// drops the scan future (#3455): `tokio::process::Command` defaults
    /// `kill_on_drop` to `false`, so without this a timed-out inline proxy
    /// scan -- or a timed-out rescan under the wider proxy_rescan_budget --
    /// leaves an orphaned grype process running to completion, unsupervised,
    /// on exactly the resource-constrained box that timed out in the first
    /// place.
    #[test]
    fn test_grype_spawn_sets_kill_on_drop() {
        let body = grype_spawn_body();
        assert!(
            body.contains("kill_on_drop(true)"),
            "the grype Command must set kill_on_drop(true) so a timed-out \
             scan's child process is killed, not orphaned. Body: {}",
            body
        );
    }

    /// Verified against grype 0.113.0 and the 0.117.0 that ships in the
    /// backend image: pointing `cyclonedx-json=` at an unwritable path makes
    /// grype exit 1 with EMPTY stdout — the findings are lost with the BOM. The BOM is therefore only ever requested at a path
    /// whose directory we just created, and the request is skippable.
    #[test]
    fn test_grype_bom_path_is_optional_so_an_unwritable_dir_cannot_fail_the_scan() {
        let body = grype_spawn_body();
        assert!(
            body.contains("match bom_path {") && body.contains("None => {"),
            "run_grype_with_catalog must accept `bom_path: None` and fall back \
             to the plain `-o json` invocation. Body: {}",
            body
        );
        let src = include_str!("grype_scanner.rs");
        let start = src
            .find("async fn bom_sidecar_path(")
            .expect("bom_sidecar_path must exist");
        let rest = &src[start..];
        let sidecar = &rest[..rest.find("\n    }\n").unwrap_or(rest.len())];
        assert!(
            sidecar.contains("create_dir_all") && sidecar.contains("return None"),
            "bom_sidecar_path must create the directory and return None when it \
             cannot, rather than handing grype an unwritable path. Body: {}",
            sidecar
        );
    }

    /// Regression guard for the env-var defaults applied to the grype
    /// subprocess. The Dockerfile sets these too, but a Helm chart or k8s
    /// deployment that *replaces* the container env (rather than appending)
    /// would lose the Dockerfile values. Pinning them at the `Command`
    /// level keeps the scanner working under either deployment shape.
    #[test]
    fn test_grype_invocation_pins_db_auto_update_env_vars() {
        let src = include_str!("grype_scanner.rs");
        // The fourth member of the set. It is resolved rather than pinned (see
        // `resolve_grype_db_cache_dir`), so the assertion is that the spawn
        // site sets it at all — the resolution rules have their own unit tests
        // below. Without this, GRYPE_DB_CACHE_DIR is image-ENV-only and an
        // env-replacing deployment sends grype to $HOME/.cache/grype, which is
        // `/.cache/grype` and unwritable under restricted-v2 (#3434).
        let body = grype_spawn_body();
        assert!(
            body.contains("grype_db_env()") && body.contains("command.env(key, value)"),
            "run_grype_with_catalog must apply grype_db_env() to the child, \
             not rely on it being inherited from the image ENV. Body: {}",
            body
        );
        let helper = {
            let start = src
                .find("fn grype_db_env()")
                .expect("grype_db_env must exist");
            let rest = &src[start..];
            &rest[..rest.find("\n}\n").expect("grype_db_env body")]
        };
        assert!(
            helper.contains("env.push((\"GRYPE_DB_CACHE_DIR\", dir))"),
            "grype_db_env must carry the resolved GRYPE_DB_CACHE_DIR (#3434): {helper}"
        );

        for (var, why) in [
            (
                "GRYPE_DB_AUTO_UPDATE",
                "would let Grype refetch the DB and fail in egress-restricted envs (#1001)",
            ),
            (
                "GRYPE_DB_VALIDATE_AGE",
                "would let Grype reject the seeded DB once it ages past 5 days (#1001 followup)",
            ),
            (
                "GRYPE_CHECK_FOR_APP_UPDATE",
                "would let Grype phone home for self-updates and add a network dependency",
            ),
        ] {
            assert!(
                src.contains(&format!("(\"{}\", \"false\".to_string())", var)),
                "run_grype_target must pin {}=\"false\" at the subprocess level; \
                 removing it {}",
                var,
                why
            );
        }
    }

    /// `resolve_grype_db_cache_dir` must never override an operator's explicit
    /// choice, must rescue the in-image case where the env was wiped, and must
    /// stay out of the way everywhere else (a dev box has no
    /// /home/artifact/.cache/grype and grype's own $HOME default is correct
    /// there).
    #[test]
    fn test_grype_db_env_pins_the_db_vars_for_scan_and_probe() {
        // #3014: the provenance probe and the scan child share this env.
        let env = grype_db_env();
        for var in [
            "GRYPE_DB_AUTO_UPDATE",
            "GRYPE_DB_VALIDATE_AGE",
            "GRYPE_CHECK_FOR_APP_UPDATE",
        ] {
            assert!(
                env.iter().any(|(k, v)| *k == var && v == "false"),
                "{var} must be pinned to false: {env:?}"
            );
        }
    }

    #[test]
    fn test_resolve_grype_db_cache_dir_rules() {
        // Explicit value wins, in the image or out of it.
        assert_eq!(
            resolve_grype_db_cache_dir(Some("/custom/db".to_string()), true),
            Some("/custom/db".to_string())
        );
        assert_eq!(
            resolve_grype_db_cache_dir(Some("/custom/db".to_string()), false),
            Some("/custom/db".to_string())
        );
        // Wiped (unset, or set-to-empty by a chart) inside the image: name the
        // seeded directory rather than letting grype fall back to $HOME.
        assert_eq!(
            resolve_grype_db_cache_dir(None, true),
            Some(SEEDED_GRYPE_DB_CACHE_DIR.to_string())
        );
        assert_eq!(
            resolve_grype_db_cache_dir(Some("   ".to_string()), true),
            Some(SEEDED_GRYPE_DB_CACHE_DIR.to_string())
        );
        // Outside the image: leave grype's own default alone.
        assert_eq!(resolve_grype_db_cache_dir(None, false), None);
        assert_eq!(resolve_grype_db_cache_dir(Some(String::new()), false), None);
    }

    /// The fallback path is only useful if it is the path the image actually
    /// seeds. Read it off the Dockerfile rather than trusting the constant.
    #[test]
    fn test_seeded_grype_db_cache_dir_matches_the_dockerfile() {
        let dockerfile = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("backend crate has a parent directory (repo root)")
            .join("docker/Dockerfile.backend");
        let content = std::fs::read_to_string(&dockerfile)
            .unwrap_or_else(|e| panic!("read {}: {e}", dockerfile.display()));
        assert!(
            content.contains(&format!("GRYPE_DB_CACHE_DIR={SEEDED_GRYPE_DB_CACHE_DIR}")),
            "docker/Dockerfile.backend no longer sets \
             GRYPE_DB_CACHE_DIR={SEEDED_GRYPE_DB_CACHE_DIR}; the in-image \
             fallback in resolve_grype_db_cache_dir now points somewhere the \
             image does not seed"
        );
        assert!(
            content.contains(&format!("/grype-db {SEEDED_GRYPE_DB_CACHE_DIR}")),
            "docker/Dockerfile.backend no longer COPYs the seeded DB to \
             {SEEDED_GRYPE_DB_CACHE_DIR}"
        );
    }

    // -----------------------------------------------------------------------
    // #1273: convert_packages produces a scan_packages inventory row for
    // every artifact Grype matched a CVE on, so SBOM generation surfaces the
    // vulnerable component even when Trivy's filesystem inventory missed it
    // (transitive node_module deeper than Trivy walked, ecosystem with no
    // Trivy parser, etc.). The original behaviour was `ScanOutput::findings_
    // only` which left `packages` empty and made the SBOM read path return
    // Trivy's incomplete list with no fallback for the Grype side.
    // -----------------------------------------------------------------------

    /// Regression test for #1273. A Grype match on a package not enumerated
    /// by Trivy must surface as a `scan_packages` inventory row so the SBOM
    /// `components` list includes the vulnerable component. Pre-fix, the
    /// returned packages Vec was unconditionally empty.
    #[test]
    fn test_convert_packages_emits_inventory_for_each_match() {
        let report = GrypeReport {
            matches: vec![GrypeMatch {
                vulnerability: GrypeVulnerability {
                    id: "CVE-2021-44228".to_string(),
                    severity: "Critical".to_string(),
                    description: None,
                    fix: None,
                    urls: None,
                },
                artifact: GrypeArtifact {
                    name: "log4j-core".to_string(),
                    version: "2.14.1".to_string(),
                    artifact_type: Some("java-archive".to_string()),
                    purl: None,
                    licenses: None,
                },
                related_vulnerabilities: vec![],
            }],
        };

        let packages = GrypeScanner::convert_packages(&report);
        assert_eq!(
            packages.len(),
            1,
            "one match must produce one inventory row"
        );
        assert_eq!(packages[0].name, "log4j-core");
        assert_eq!(packages[0].version.as_deref(), Some("2.14.1"));
        assert_eq!(
            packages[0].purl.as_deref(),
            Some("pkg:maven/log4j-core@2.14.1"),
            "java-archive grype type must synthesize a pkg:maven/... PURL"
        );
        assert_eq!(
            packages[0].source_target.as_deref(),
            Some("java-archive"),
            "Grype's artifact.type belongs in source_target so the SBOM \
             writer can surface ecosystem context without smuggling it into \
             the bare name (mirrors the #1311 contract)"
        );
    }

    /// Multiple CVEs on the same (name, version) must collapse to a single
    /// inventory row. Grype emits one match per CVE, so without dedup a
    /// package with 5 CVEs would produce 5 identical scan_packages rows and
    /// the DB's `scan_packages_unique_per_scan` index would reject 4 of them
    /// (counting as inventory failures in the metrics layer).
    #[test]
    fn test_convert_packages_dedupes_by_name_and_version() {
        let mk_match = |cve: &str| GrypeMatch {
            vulnerability: GrypeVulnerability {
                id: cve.to_string(),
                severity: "High".to_string(),
                description: None,
                fix: None,
                urls: None,
            },
            artifact: GrypeArtifact {
                name: "lodash".to_string(),
                version: "4.17.20".to_string(),
                artifact_type: Some("npm".to_string()),
                purl: None,
                licenses: None,
            },
            related_vulnerabilities: vec![],
        };
        let report = GrypeReport {
            matches: vec![
                mk_match("CVE-2021-23337"),
                mk_match("CVE-2020-28500"),
                mk_match("CVE-2021-23337"), // exact duplicate, also dedup'd
            ],
        };

        let packages = GrypeScanner::convert_packages(&report);
        assert_eq!(
            packages.len(),
            1,
            "three matches on (lodash, 4.17.20) must collapse to one inventory row"
        );
        assert_eq!(packages[0].purl.as_deref(), Some("pkg:npm/lodash@4.17.20"));
    }

    /// Grype v0.50+ emits `artifact.purl` directly. Prefer it over the
    /// synthesized form because Grype's normalization handles edge cases a
    /// from-scratch builder would miss (namespaced npm scopes, Maven
    /// group/artifact split, Go module path encoding).
    #[test]
    fn test_convert_packages_prefers_native_grype_purl() {
        let report = GrypeReport {
            matches: vec![GrypeMatch {
                vulnerability: GrypeVulnerability {
                    id: "CVE-2024-0001".to_string(),
                    severity: "Medium".to_string(),
                    description: None,
                    fix: None,
                    urls: None,
                },
                artifact: GrypeArtifact {
                    name: "@types/node".to_string(),
                    version: "20.0.0".to_string(),
                    artifact_type: Some("npm".to_string()),
                    purl: Some("pkg:npm/%40types/node@20.0.0".to_string()),
                    licenses: None,
                },
                related_vulnerabilities: vec![],
            }],
        };

        let packages = GrypeScanner::convert_packages(&report);
        assert_eq!(packages.len(), 1);
        assert_eq!(
            packages[0].purl.as_deref(),
            Some("pkg:npm/%40types/node@20.0.0"),
            "Grype's emitted PURL must be preferred over the synthesized form \
             so namespaced npm scopes survive the round-trip"
        );
    }

    /// Empty name rows are dropped (data-quality filter mirroring the Trivy
    /// path's `filter(|p| !p.name.is_empty())`).
    #[test]
    fn test_convert_packages_drops_empty_name() {
        let report = GrypeReport {
            matches: vec![GrypeMatch {
                vulnerability: GrypeVulnerability {
                    id: "CVE-2024-0002".to_string(),
                    severity: "Low".to_string(),
                    description: None,
                    fix: None,
                    urls: None,
                },
                artifact: GrypeArtifact {
                    name: "".to_string(),
                    version: "1.0.0".to_string(),
                    artifact_type: Some("npm".to_string()),
                    purl: None,
                    licenses: None,
                },
                related_vulnerabilities: vec![],
            }],
        };
        assert!(GrypeScanner::convert_packages(&report).is_empty());
    }

    /// Unknown Grype types yield `None` for the PURL field rather than a
    /// `pkg:generic/...` string. A bogus PURL is worse than a missing one
    /// because downstream attestation tooling will reject the whole SBOM,
    /// whereas a missing PURL just drops the field on that one row.
    #[test]
    fn test_convert_packages_unknown_type_drops_purl_keeps_row() {
        let report = GrypeReport {
            matches: vec![GrypeMatch {
                vulnerability: GrypeVulnerability {
                    id: "CVE-2024-0003".to_string(),
                    severity: "Medium".to_string(),
                    description: None,
                    fix: None,
                    urls: None,
                },
                artifact: GrypeArtifact {
                    name: "esoteric-pkg".to_string(),
                    version: "1.2.3".to_string(),
                    artifact_type: Some("not-a-known-grype-type".to_string()),
                    purl: None,
                    licenses: None,
                },
                related_vulnerabilities: vec![],
            }],
        };
        let packages = GrypeScanner::convert_packages(&report);
        assert_eq!(packages.len(), 1, "unknown type must keep the row");
        assert!(
            packages[0].purl.is_none(),
            "unknown grype type must drop the PURL field rather than fabricate one"
        );
        assert_eq!(packages[0].name, "esoteric-pkg");
        assert_eq!(packages[0].version.as_deref(), Some("1.2.3"));
    }

    /// Empty matches list yields an empty packages Vec — preserves the
    /// pre-#1273 behaviour for clean artifacts, with the SBOM read path
    /// falling through to Trivy's inventory exactly as before.
    #[test]
    fn test_convert_packages_empty_report() {
        let report = GrypeReport { matches: vec![] };
        assert!(GrypeScanner::convert_packages(&report).is_empty());
    }

    /// Coverage for `grype_type_to_purl_type` token-by-token. The set is
    /// stable per Syft's `pkg.Type` enum and any change here will surface
    /// in this test as a code-review checkpoint.
    #[test]
    fn test_grype_type_to_purl_type_known_mappings() {
        for (grype_type, expected_purl_type) in [
            ("npm", "npm"),
            ("python", "pypi"),
            ("gem", "gem"),
            ("java-archive", "maven"),
            ("go-module", "golang"),
            ("rust-crate", "cargo"),
            ("apk", "apk"),
            ("deb", "deb"),
            ("rpm", "rpm"),
            ("dotnet", "nuget"),
            ("php-composer", "composer"),
        ] {
            assert_eq!(
                grype_type_to_purl_type(grype_type),
                Some(expected_purl_type),
                "grype type '{}' must map to purl type '{}'",
                grype_type,
                expected_purl_type
            );
        }
        assert_eq!(
            grype_type_to_purl_type("totally-fake-type"),
            None,
            "unknown grype types must return None so the caller drops the PURL"
        );
    }

    /// Grype JSON containing both an `artifact.purl` and a `licenses` block
    /// must round-trip through serde into the new fields. Pins the wire
    /// format we care about so a Grype upgrade that renames either field is
    /// caught by tests rather than at runtime when the SBOM inventory
    /// silently loses license/PURL coverage.
    #[test]
    fn test_grype_report_deserializes_purl_and_licenses() {
        let json = r#"{
            "matches": [{
                "vulnerability": {
                    "id": "CVE-2024-9999",
                    "severity": "High"
                },
                "artifact": {
                    "name": "openssl",
                    "version": "3.0.0",
                    "type": "deb",
                    "purl": "pkg:deb/debian/openssl@3.0.0",
                    "licenses": [
                        {"value": "Apache-2.0", "spdxExpression": "Apache-2.0", "type": "declared"}
                    ]
                }
            }]
        }"#;

        let report: GrypeReport = serde_json::from_str(json).expect("must parse");
        let artifact = &report.matches[0].artifact;
        assert_eq!(
            artifact.purl.as_deref(),
            Some("pkg:deb/debian/openssl@3.0.0")
        );
        let licenses = artifact.licenses.as_ref().expect("licenses must parse");
        assert_eq!(licenses.len(), 1);
        assert_eq!(licenses[0].value.as_deref(), Some("Apache-2.0"));
        assert_eq!(licenses[0].spdx_expression.as_deref(), Some("Apache-2.0"));

        let packages = GrypeScanner::convert_packages(&report);
        assert_eq!(packages.len(), 1);
        assert_eq!(
            packages[0].purl.as_deref(),
            Some("pkg:deb/debian/openssl@3.0.0")
        );
        assert_eq!(
            packages[0].license.as_deref(),
            Some("Apache-2.0"),
            "valid SPDX licenses must pass through the sanitizer unchanged"
        );
    }

    /// Regression: Grype emits `artifact.licenses` entries as either an object
    /// or a bare string (an SPDX id or a URL). The struct-only deserialize
    /// aborted the whole report parse on the first string-shaped license
    /// (`invalid type: string "...", expected struct GrypeLicense`), turning a
    /// successful scan into a hard failure. The string below is the literal
    /// value `grype log4j-core-2.14.1.jar -o json` (v0.114.0) produced. Both
    /// shapes — and a mix of the two in one array — must parse.
    #[test]
    fn test_grype_license_accepts_bare_string_and_object() {
        let json = r#"{
            "matches": [{
                "vulnerability": {
                    "id": "CVE-2024-0001",
                    "severity": "High"
                },
                "artifact": {
                    "name": "libfoo",
                    "version": "1.0.0",
                    "type": "deb",
                    "licenses": [
                        "https://www.apache.org/licenses/LICENSE-2.0.txt",
                        {"value": "MIT", "spdxExpression": "MIT", "type": "declared"}
                    ]
                }
            }]
        }"#;

        // On `main` this `from_str` fails with `invalid type: string "..."`.
        let report: GrypeReport = serde_json::from_str(json).expect("must parse");
        let licenses = report.matches[0]
            .artifact
            .licenses
            .as_ref()
            .expect("licenses must parse");
        assert_eq!(licenses.len(), 2);

        // Bare string -> value only, no SPDX expression.
        assert_eq!(
            licenses[0].value.as_deref(),
            Some("https://www.apache.org/licenses/LICENSE-2.0.txt")
        );
        assert_eq!(licenses[0].spdx_expression.as_deref(), None);

        // Object form -> both fields preserved.
        assert_eq!(licenses[1].value.as_deref(), Some("MIT"));
        assert_eq!(licenses[1].spdx_expression.as_deref(), Some("MIT"));
    }

    #[cfg(unix)]
    fn executable(path: &Path, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::write(path, body).expect("write");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    }

    #[cfg(unix)]
    #[test]
    fn find_grype_takes_only_an_executable_on_path() {
        let empty = tempfile::tempdir().expect("tempdir");
        let not_executable = tempfile::tempdir().expect("tempdir");
        let installed = tempfile::tempdir().expect("tempdir");
        std::fs::write(not_executable.path().join(GRYPE_EXECUTABLE), b"").expect("write");
        executable(&installed.path().join(GRYPE_EXECUTABLE), "");
        let path = |dirs: &[&Path]| std::env::join_paths(dirs).expect("join");

        assert_eq!(find_grype(None), None);
        assert_eq!(find_grype(Some(std::ffi::OsStr::new(""))), None);
        assert_eq!(find_grype(Some(&path(&[empty.path()]))), None);
        assert_eq!(
            find_grype(Some(&path(&[empty.path(), not_executable.path()]))),
            None
        );
        assert_eq!(
            find_grype(Some(&path(&[
                empty.path(),
                not_executable.path(),
                installed.path()
            ]))),
            Some(installed.path().join(GRYPE_EXECUTABLE))
        );
    }

    /// A pod without grype starts no grype process, for a scan or a probe, and
    /// the scan fails rather than coming back clean.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_scanner_without_grype_starts_no_process() {
        let bin = tempfile::tempdir().expect("tempdir");
        let marker = bin.path().join("ran");
        let fake = bin.path().join("grype");
        executable(
            &fake,
            &format!(
                "#!/bin/sh\ntouch '{}'\necho 'grype 0.121.3'\n",
                marker.display()
            ),
        );
        let workspace = tempfile::tempdir().expect("tempdir");
        let ws = workspace.path().to_string_lossy().into_owned();

        let installed = GrypeScanner::new(ws.clone()).with_binary(Some(fake));
        assert!(installed.is_installed());
        assert!(installed.version().await.is_some());
        assert!(
            marker.exists(),
            "the fake grype must run when it is installed"
        );
        std::fs::remove_file(&marker).expect("reset marker");

        let absent = GrypeScanner::new(ws).with_binary(None);
        assert!(!absent.is_installed());
        assert_eq!(absent.version().await, None);
        assert!(absent.vuln_db().await.is_none());
        let artifact = make_artifact("left-pad-1.3.0.tgz", "application/gzip");
        let err = absent
            .scan(&artifact, None, &Bytes::from_static(b"not scanned"))
            .await
            .expect_err("a scan without grype must fail, never come back clean");
        assert!(err.to_string().contains(GRYPE_NOT_INSTALLED), "{err}");
        assert!(!marker.exists(), "no grype process may start without grype");
    }

    /// #7258: grype stages image layers under TMPDIR, so every run gets a
    /// private TMPDIR inside the scan workspace, removed when the run ends.
    #[cfg(unix)]
    #[tokio::test]
    async fn grype_runs_with_a_private_tmpdir_in_the_scan_workspace_7258() {
        let bin = tempfile::tempdir().expect("tempdir");
        let seen = bin.path().join("tmpdir");
        let fake = bin.path().join("grype");
        // Records its TMPDIR, writes into it as stereoscope would, and answers
        // an empty report.
        executable(
            &fake,
            &format!(
                "#!/bin/sh\nprintf '%s' \"$TMPDIR\" > '{}'\n\
                 echo layer > \"$TMPDIR/layer.tar\" || exit 3\n\
                 echo '{{\"matches\":[]}}'\n",
                seen.display()
            ),
        );
        let workspace = tempfile::tempdir().expect("tempdir");
        let scanner = GrypeScanner::new(workspace.path().to_string_lossy().into_owned())
            .with_binary(Some(fake));

        let run = scanner
            .run_grype_with_catalog("dir:/nonexistent", None, &[], &[])
            .await
            .expect("the fake grype run succeeds");
        assert!(run.report.matches.is_empty());

        let tmpdir = PathBuf::from(std::fs::read_to_string(&seen).expect("TMPDIR recorded"));
        assert!(
            tmpdir.starts_with(workspace.path().join("grype-tmp")),
            "grype must get a TMPDIR inside the scan workspace, got {}",
            tmpdir.display()
        );
        assert!(
            !tmpdir.exists(),
            "the per-run TMPDIR and what grype left in it are removed after the run"
        );
    }

    /// An unusable scan workspace does not fail the scan over its temp
    /// directory: grype then runs with the inherited TMPDIR, as before #7258.
    #[cfg(unix)]
    #[tokio::test]
    async fn grype_keeps_the_inherited_tmpdir_when_the_workspace_is_unusable_7258() {
        let bin = tempfile::tempdir().expect("tempdir");
        let seen = bin.path().join("tmpdir");
        let fake = bin.path().join("grype");
        executable(
            &fake,
            &format!(
                "#!/bin/sh\nprintf '%s' \"${{TMPDIR:-unset}}\" > '{}'\n\
                 echo '{{\"matches\":[]}}'\n",
                seen.display()
            ),
        );
        let scanner =
            GrypeScanner::new("/dev/null/no-workspace".to_string()).with_binary(Some(fake));
        assert!(scanner.grype_tmp_dir().is_none());

        scanner
            .run_grype_with_catalog("dir:/nonexistent", None, &[], &[])
            .await
            .expect("the scan still runs without a private TMPDIR");
        let tmpdir = std::fs::read_to_string(&seen).expect("TMPDIR recorded");
        assert!(
            !tmpdir.starts_with("/dev/null"),
            "no TMPDIR is set when the workspace is unusable, got {tmpdir}"
        );
    }

    #[test]
    fn remember_db_build_keeps_the_last_date_when_a_probe_fails() {
        let last = std::sync::Mutex::new(None);
        assert_eq!(remember_db_build(&last, None), None, "no date seen yet");
        assert_eq!(
            remember_db_build(&last, Some("2026-12-11".to_string())).as_deref(),
            Some("2026-12-11")
        );
        assert_eq!(
            remember_db_build(&last, None).as_deref(),
            Some("2026-12-11"),
            "a failed probe keeps the last date"
        );
        assert_eq!(
            remember_db_build(&last, Some("2026-12-12".to_string())).as_deref(),
            Some("2026-12-12"),
            "a new date replaces it"
        );
        assert_eq!(
            remember_db_build(&last, None).as_deref(),
            Some("2026-12-12")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn grype_version_tracks_atomic_db_imports_without_reprobing_unchanged_files() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("vulnerability.db");
        std::fs::write(&db, "2026-12-11\n").unwrap();
        let fake = dir.path().join("grype");
        executable(
            &fake,
            r#"#!/bin/sh
echo "$1" >> "${0%/*}/calls"
if [ "$1" = db ]; then
    db="${0%/*}/vulnerability.db"
    read -r day < "$db" || exit 1
    echo "Path: $db"
    echo "Built: ${day}T01:31:31Z"
else
    echo 'grype 0.121.3'
fi
"#,
        );
        let scanner =
            GrypeScanner::new(dir.path().to_string_lossy().into_owned()).with_binary(Some(fake));
        let initial = scanner.version().await;
        assert_eq!(initial.as_deref(), Some("grype-0.121.3+db-2026-12-11"));
        assert_eq!(scanner.version().await, initial);

        // Only the inode changes. Neither the CLI nor the DB cache has expired.
        let replacement = dir.path().join("import.db");
        std::fs::write(&replacement, "2026-12-12\n").unwrap();
        let modified = db.metadata().unwrap().modified().unwrap();
        std::fs::File::open(&replacement)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        std::fs::rename(replacement, &db).unwrap();
        let (first, second) = tokio::join!(scanner.version(), scanner.version());
        assert_eq!(first.as_deref(), Some("grype-0.121.3+db-2026-12-12"));
        assert_eq!(second, first);
        assert_eq!(
            std::fs::read_to_string(dir.path().join("calls")).unwrap(),
            "--version\ndb\ndb\n"
        );
    }

    /// A `grype db status` probe that fails after one that succeeded must not
    /// drop the DB date from the version token: a bare `grype-X` never equals a
    /// stored `grype-X+db-DATE`, so every cached proxy verdict would read as
    /// stale. A process that never got a date reports the bare token, and
    /// retries the DB probe after the miss TTL instead of keeping it an hour.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_db_status_probe_keeps_the_db_build_in_the_version() {
        let bin = tempfile::tempdir().expect("tempdir");
        let db_down = bin.path().join("db-down");
        let fake = bin.path().join("grype");
        executable(
            &fake,
            &format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = db ]; then\n\
                 \x20 [ -e '{}' ] && exit 1\n\
                 \x20 echo 'Built:    2026-12-11 01:31:31 +0000 UTC'\n\
                 \x20 exit 0\n\
                 fi\n\
                 echo 'grype 0.121.3'\n",
                db_down.display()
            ),
        );
        let workspace = tempfile::tempdir().expect("tempdir");
        let ws = workspace.path().to_string_lossy().into_owned();

        let scanner = GrypeScanner::new(ws.clone()).with_binary(Some(fake.clone()));
        assert_eq!(
            scanner.version().await.as_deref(),
            Some("grype-0.121.3+db-2026-12-11")
        );

        // The DB probe now fails after a pathless status expires.
        std::fs::write(&db_down, b"").expect("db-down marker");
        scanner.cached_db_build.age_by(GRYPE_DB_STATUS_TTL).await;
        assert_eq!(
            scanner.version().await.as_deref(),
            Some("grype-0.121.3+db-2026-12-11"),
            "a failed DB probe keeps the last date"
        );
        {
            let entry = scanner.cached_db_build.entry.lock().await;
            let miss = entry.as_ref().unwrap();
            assert!(miss.value.is_none());
            assert_eq!(miss.ttl, Some(VERSION_CACHE_MISS_TTL));
        }

        // A process that never got a date reports the bare CLI token.
        let cold = GrypeScanner::new(ws).with_binary(Some(fake));
        assert_eq!(cold.version().await.as_deref(), Some("grype-0.121.3"));

        // Once the DB probe works again, the next probe after the miss TTL
        // restores the date.
        std::fs::remove_file(&db_down).expect("remove db-down marker");
        assert_eq!(cold.version().await.as_deref(), Some("grype-0.121.3"));
        cold.cached_db_build.age_by(VERSION_CACHE_MISS_TTL).await;
        assert_eq!(
            cold.version().await.as_deref(),
            Some("grype-0.121.3+db-2026-12-11")
        );
    }

    #[test]
    fn grype_absence_notice_says_what_still_runs() {
        assert_eq!(grype_absence_notice(true, false, true), None);
        assert_eq!(grype_absence_notice(true, true, false), None);

        let (error, text) = grype_absence_notice(false, false, true).expect("notice");
        assert!(
            error && text.contains("SCAN_QUEUE_ENABLED is off"),
            "{text}"
        );
        let (error, text) = grype_absence_notice(false, true, true).expect("notice");
        assert!(error && text.contains("SCAN_WORKER_ENABLED"), "{text}");
        let (error, text) = grype_absence_notice(false, true, false).expect("notice");
        assert!(!error && text.contains("fail closed"), "{text}");
    }
}
