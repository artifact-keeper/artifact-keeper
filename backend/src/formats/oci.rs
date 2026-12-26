//! Docker/OCI format handler (Registry API v2).
//!
//! Implements OCI Distribution Specification for container images.

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};
use crate::formats::FormatHandler;
use crate::models::repository::RepositoryFormat;

/// OCI/Docker format handler
pub struct OciHandler;

impl OciHandler {
    pub fn new() -> Self {
        Self
    }

    /// Parse OCI path
    /// Formats:
    ///   /v2/<name>/manifests/<reference>
    ///   /v2/<name>/blobs/<digest>
    ///   /v2/<name>/blobs/uploads/
    pub fn parse_path(path: &str) -> Result<OciPathInfo> {
        let path = path.trim_start_matches('/');

        if !path.starts_with("v2/") {
            return Err(AppError::Validation(
                "OCI path must start with v2/".to_string(),
            ));
        }

        let rest = &path[3..];
        let parts: Vec<&str> = rest.split('/').collect();

        if parts.len() < 2 {
            return Err(AppError::Validation("Invalid OCI path".to_string()));
        }

        // Find the operation part (manifests, blobs, etc.)
        let op_index = parts
            .iter()
            .position(|&p| p == "manifests" || p == "blobs" || p == "tags");

        match op_index {
            Some(idx) => {
                let name = parts[..idx].join("/");
                let operation = parts[idx];

                match operation {
                    "manifests" => {
                        let reference = parts.get(idx + 1).map(|s| s.to_string());
                        Ok(OciPathInfo {
                            name,
                            operation: OciOperation::Manifest,
                            reference,
                            digest: None,
                        })
                    }
                    "blobs" => {
                        if parts.get(idx + 1) == Some(&"uploads") {
                            // Blob upload
                            let upload_id = parts.get(idx + 2).map(|s| s.to_string());
                            Ok(OciPathInfo {
                                name,
                                operation: OciOperation::BlobUpload,
                                reference: upload_id,
                                digest: None,
                            })
                        } else {
                            // Blob fetch
                            let digest = parts.get(idx + 1).map(|s| s.to_string());
                            Ok(OciPathInfo {
                                name,
                                operation: OciOperation::Blob,
                                reference: None,
                                digest,
                            })
                        }
                    }
                    "tags" => {
                        // Tag list
                        Ok(OciPathInfo {
                            name,
                            operation: OciOperation::TagList,
                            reference: None,
                            digest: None,
                        })
                    }
                    _ => Err(AppError::Validation(format!(
                        "Unknown OCI operation: {}",
                        operation
                    ))),
                }
            }
            None => Err(AppError::Validation(
                "Missing OCI operation in path".to_string(),
            )),
        }
    }

    /// Parse an OCI manifest
    pub fn parse_manifest(content: &[u8]) -> Result<OciManifest> {
        serde_json::from_slice(content)
            .map_err(|e| AppError::Validation(format!("Invalid OCI manifest: {}", e)))
    }

    /// Validate a digest format
    pub fn validate_digest(digest: &str) -> Result<()> {
        // Format: algorithm:hex
        let parts: Vec<&str> = digest.split(':').collect();
        if parts.len() != 2 {
            return Err(AppError::Validation(
                "Invalid digest format, expected algorithm:hex".to_string(),
            ));
        }

        let algorithm = parts[0];
        let hex_hash = parts[1];

        match algorithm {
            "sha256" => {
                if hex_hash.len() != 64 {
                    return Err(AppError::Validation(
                        "SHA256 digest must be 64 hex characters".to_string(),
                    ));
                }
            }
            "sha512" => {
                if hex_hash.len() != 128 {
                    return Err(AppError::Validation(
                        "SHA512 digest must be 128 hex characters".to_string(),
                    ));
                }
            }
            _ => {
                return Err(AppError::Validation(format!(
                    "Unsupported digest algorithm: {}",
                    algorithm
                )));
            }
        }

        // Validate hex characters
        if !hex_hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(AppError::Validation(
                "Digest contains non-hex characters".to_string(),
            ));
        }

        Ok(())
    }
}

impl Default for OciHandler {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl FormatHandler for OciHandler {
    fn format(&self) -> RepositoryFormat {
        RepositoryFormat::Docker
    }

    async fn parse_metadata(&self, path: &str, content: &Bytes) -> Result<serde_json::Value> {
        let info = Self::parse_path(path)?;

        let mut metadata = serde_json::json!({
            "name": info.name,
            "operation": format!("{:?}", info.operation),
        });

        if let Some(ref reference) = info.reference {
            metadata["reference"] = serde_json::Value::String(reference.clone());
        }

        if let Some(ref digest) = info.digest {
            metadata["digest"] = serde_json::Value::String(digest.clone());
        }

        // Parse manifest if this is a manifest operation
        if matches!(info.operation, OciOperation::Manifest) && !content.is_empty() {
            if let Ok(manifest) = Self::parse_manifest(content) {
                metadata["schemaVersion"] =
                    serde_json::Value::Number(manifest.schema_version.into());
                if let Some(media_type) = manifest.media_type {
                    metadata["mediaType"] = serde_json::Value::String(media_type);
                }
                if let Some(config) = manifest.config {
                    metadata["config"] = serde_json::json!({
                        "mediaType": config.media_type,
                        "size": config.size,
                        "digest": config.digest,
                    });
                }
                metadata["layerCount"] = serde_json::Value::Number(manifest.layers.len().into());
            }
        }

        Ok(metadata)
    }

    async fn validate(&self, path: &str, content: &Bytes) -> Result<()> {
        let info = Self::parse_path(path)?;

        // Validate digest format if present
        if let Some(ref digest) = info.digest {
            Self::validate_digest(digest)?;
        }

        // Validate manifest if this is a manifest operation
        if matches!(info.operation, OciOperation::Manifest) && !content.is_empty() {
            let _manifest = Self::parse_manifest(content)?;
        }

        Ok(())
    }

    async fn generate_index(&self) -> Result<Option<Vec<(String, Bytes)>>> {
        // OCI doesn't use static index files
        Ok(None)
    }
}

/// OCI path info
#[derive(Debug)]
pub struct OciPathInfo {
    pub name: String,
    pub operation: OciOperation,
    pub reference: Option<String>,
    pub digest: Option<String>,
}

/// OCI operation type
#[derive(Debug)]
pub enum OciOperation {
    Manifest,
    Blob,
    BlobUpload,
    TagList,
}

/// OCI manifest (Image Manifest or Index)
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciManifest {
    pub schema_version: u32,
    pub media_type: Option<String>,
    pub config: Option<OciDescriptor>,
    #[serde(default)]
    pub layers: Vec<OciDescriptor>,
    #[serde(default)]
    pub manifests: Vec<OciManifestDescriptor>, // For manifest index
    pub annotations: Option<std::collections::HashMap<String, String>>,
}

/// OCI content descriptor
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciDescriptor {
    pub media_type: String,
    pub digest: String,
    pub size: i64,
    pub urls: Option<Vec<String>>,
    pub annotations: Option<std::collections::HashMap<String, String>>,
}

/// OCI manifest descriptor (for index)
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OciManifestDescriptor {
    pub media_type: String,
    pub digest: String,
    pub size: i64,
    pub platform: Option<OciPlatform>,
    pub annotations: Option<std::collections::HashMap<String, String>>,
}

/// OCI platform specification
#[derive(Debug, Serialize, Deserialize)]
pub struct OciPlatform {
    pub architecture: String,
    pub os: String,
    #[serde(rename = "os.version")]
    pub os_version: Option<String>,
    #[serde(rename = "os.features")]
    pub os_features: Option<Vec<String>>,
    pub variant: Option<String>,
}

// OCI media types
pub mod media_types {
    pub const MANIFEST_V2: &str = "application/vnd.docker.distribution.manifest.v2+json";
    pub const MANIFEST_LIST: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
    pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
    pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
    pub const CONFIG: &str = "application/vnd.docker.container.image.v1+json";
    pub const OCI_CONFIG: &str = "application/vnd.oci.image.config.v1+json";
    pub const LAYER_TAR_GZIP: &str = "application/vnd.docker.image.rootfs.diff.tar.gzip";
    pub const OCI_LAYER_TAR_GZIP: &str = "application/vnd.oci.image.layer.v1.tar+gzip";
}

/// Config mediaTypes whose presence means "this manifest describes a real,
/// runnable container image rootfs" — the only configs the image-vuln
/// scanners (Trivy/Grype `registry:` mode) should be routed to. OCI
/// image-spec config and Docker schema2 container config. Anything else
/// (Helm `vnd.cncf.helm.config`, WASM `vnd.wasm.config`, the empty-artifact
/// `vnd.oci.empty`, SBOM/attestation configs) is NOT a container image.
pub(crate) const CONTAINER_IMAGE_CONFIG_MEDIA_TYPES: [&str; 2] = [
    media_types::OCI_CONFIG, // application/vnd.oci.image.config.v1+json
    media_types::CONFIG,     // application/vnd.docker.container.image.v1+json
];

/// Layer mediaTypes that positively identify a NON-image OCI artifact even
/// when its config mediaType is the standard image config. cosign signatures
/// reuse `application/vnd.oci.image.config.v1+json` as their config (sigstore
/// SIGNATURE_SPEC), so the config allow-list alone would admit them; the
/// discriminating signal is the layer mediaType. Matched as a substring so
/// versioned variants are covered.
pub(crate) const NON_IMAGE_LAYER_MEDIA_TYPE_MARKERS: [&str; 6] = [
    "vnd.dev.cosign",              // cosign signature layer
    "in-toto",                     // SLSA / in-toto attestation
    "spdx",                        // SPDX SBOM
    "cyclonedx",                   // CycloneDX SBOM
    "vnd.cncf.helm.chart.content", // Helm chart payload (belt-and-suspenders)
    "wasm",                        // WASM module payload (application/wasm, ...+wasm)
];

/// True when `media_type` is a real container **rootfs layer** — the thing a
/// runtime actually unpacks into the filesystem it runs, and therefore the
/// only kind of layer that can carry vulnerable content.
///
/// Deliberately shaped as "is a tar stream AND is not a known non-image
/// payload" rather than an allow-list of exact strings, so the OCI/Docker
/// variants (`tar`, `tar+gzip`, `tar+zstd`, `nondistributable`, Docker's
/// `rootfs.diff.tar.gzip` / `foreign.diff.tar.gzip`) are all covered without
/// enumerating them. The marker exclusion is what keeps a Helm chart payload
/// (`vnd.cncf.helm.chart.content.v1.tar+gzip` — a tar, but not a rootfs)
/// from counting.
fn is_container_rootfs_layer(media_type: &str) -> bool {
    let mt = media_type.to_ascii_lowercase();
    mt.contains("tar")
        && !NON_IMAGE_LAYER_MEDIA_TYPE_MARKERS
            .iter()
            .any(|marker| mt.contains(marker))
}

/// Would a container runtime RUN this manifest body as an image? (#3003 PR-2,
/// round 2.)
///
/// This is the consumer-faithful predicate the inline proxy scan gate keys on.
/// It answers exactly one question — "can these bytes become a running
/// container?" — and it answers it from the two things a runtime actually
/// requires:
///
///   1. an **image config** descriptor ([`CONTAINER_IMAGE_CONFIG_MEDIA_TYPES`]),
///      and
///   2. at least one **real rootfs layer** ([`is_container_rootfs_layer`]).
///
/// Everything else in the body is ignored ON PURPOSE, because everything else
/// is attacker-controllable decoration that does not change what runs:
///
/// * A co-present `manifests` array does NOT make it an index. A body with a
///   real config + real layers *and* a cosmetic `"manifests": []` is still a
///   runnable image; a classifier that checked `manifests` first would call it
///   an index and wave it through unscanned.
/// * A decoy non-image layer (a lone `vnd.dev.cosign…` / `…+wasm` /
///   `spdx` descriptor sitting next to the real `tar+gzip` layer) does NOT
///   make it a signature or an SBOM. The runtime still unpacks the real layer.
///   The decoy layer is simply not a catalog source — it is not an exemption.
///
/// Both of those were live bypasses of the first cut of this gate: the
/// vulnerable image was served `200` unscanned because the classifier
/// disagreed with what `docker pull` would actually run.
///
/// Returns `false` for a pure index (no config of its own — the platform child
/// the client resolves next re-enters this gate and IS scanned), for genuine
/// non-image OCI artifacts (Helm charts, cosign signatures, SBOM/attestation,
/// WASM modules — no image config and/or no rootfs layer), for an image config
/// with no layers (nothing to unpack, nothing to grade), and for an
/// body that is not JSON (not a consumable image; the cache path already
/// refuses to tag one).
///
/// Only the fields above are read, not the typed manifest: that parse rejects
/// the whole body for one missing field elsewhere, such as a `manifests` entry
/// without a `size`, and the image would then pass for an index.
/// `scanner_service::classify_oci_manifest_for_proxy_scan` still refuses such a body before
/// it asks this.
pub fn oci_manifest_is_runnable_image(body: &[u8]) -> bool {
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    // Without a config digest nothing records the blobs the image needs.
    let has_image_config = names_an_image_config(&json)
        && json
            .pointer("/config/mediaType")
            .and_then(|m| m.as_str())
            .is_some_and(|m| CONTAINER_IMAGE_CONFIG_MEDIA_TYPES.contains(&m));
    if !has_image_config {
        return false;
    }
    // A layer type containerd unpacks counts whatever suffix it carries, so a
    // non-image marker appended to a real layer type (`...tar+spdx`) cannot
    // turn an image into an unscanned non-image.
    json.get("layers")
        .and_then(|l| l.as_array())
        .into_iter()
        .flatten()
        .filter_map(|layer| layer.get("mediaType")?.as_str())
        .any(|m| is_container_rootfs_layer(m) || containerd_unpacks_layer(m))
}

/// Whether a manifest names an image config, the field that makes the push and
/// proxy paths record the blobs it needs (`manifest_blob_refs`).
pub(crate) fn names_an_image_config(json: &serde_json::Value) -> bool {
    json.pointer("/config/digest")
        .is_some_and(|d| d.is_string())
}

/// Lower-cased media type without parameters.
pub(crate) fn bare_media_type(media_type: &str) -> String {
    media_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

/// A layer containerd would unpack: an OCI image layer or Docker rootfs type,
/// whatever suffix follows.
pub(crate) fn containerd_unpacks_layer(media_type: &str) -> bool {
    let mt = bare_media_type(media_type);
    mt.starts_with("application/vnd.oci.image.layer.")
        || mt.starts_with("application/vnd.docker.image.rootfs.")
}

/// Whether a content-type string identifies an OCI / Docker image index
/// (a "manifest list"). These manifests carry no layers of their own;
/// they reference per-architecture child manifests by digest, which is
/// what the storage GC's `oci_manifest_refs` table tracks for #1179.
///
/// The match is on the bare media type, ignoring `;` parameters and
/// surrounding whitespace, so clients that include charset hints still
/// trip the right branch.
pub(crate) fn is_index_content_type(content_type: &str) -> bool {
    let bare = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        bare.as_str(),
        "application/vnd.oci.image.index.v1+json"
            | "application/vnd.docker.distribution.manifest.list.v2+json"
    )
}

pub(crate) const OCI_INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

pub(crate) const OCI_IMAGE_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// Content-based classification of a manifest body, independent of the
/// declared media type.
///
/// The blob-GC readiness gate keys on the stored `manifest_content_type`,
/// which is the (absent/spoofable) request/upstream header. So an index
/// pushed with an image/missing Content-Type — or a degenerate body with
/// neither a `manifests` array nor a `config` descriptor — must be
/// recognised by CONTENT, else it lands as a ref-less "live image" and pins
/// the gate forever (#1409 C1). Classifying by content lets the push path
/// reject the degenerate case and lets callers store a media type that
/// matches the body.
#[derive(Debug)]
pub(crate) enum ManifestClass {
    /// Has a `manifests` array: an image index / manifest list. Protected
    /// through `oci_manifest_refs`, not `manifest_blob_refs`.
    Index,
    /// Has a `config` descriptor: a normal image manifest.
    Image,
    /// Unparseable, or neither an index nor an image. The push path rejects
    /// these; nothing may create a live tag for one.
    Malformed,
}

pub(crate) fn classify_manifest(body: &[u8]) -> ManifestClass {
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(body) else {
        return ManifestClass::Malformed;
    };
    // "Is a runnable image" WINS over a co-present `manifests` array (#3003
    // round 2). A body carrying a real image config + real rootfs layers AND a
    // (possibly empty) `manifests` array is what a runtime runs as an IMAGE,
    // so it must be classified as one:
    //
    //   * security — the inline proxy scan gate keys on this class, and the
    //     manifests-array-first order let a real image be waved through as an
    //     "index" and served unscanned;
    //   * GC correctness — the same body previously recorded
    //     `oci_manifest_refs` for its (often empty) children and NO
    //     `manifest_blob_refs`, i.e. exactly the ref-less live tag that pins
    //     the blob-GC readiness gate deployment-wide (#1409 C1).
    //
    // Only a PURE index — a `manifests` array with no image config of its own
    // — stays `Index`.
    if oci_manifest_is_runnable_image(body) {
        return ManifestClass::Image;
    }
    if json.get("manifests").and_then(|m| m.as_array()).is_some() {
        return ManifestClass::Index;
    }
    if json
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(|d| d.as_str())
        .is_some()
    {
        return ManifestClass::Image;
    }
    ManifestClass::Malformed
}

/// The media type to STORE in `oci_tags.manifest_content_type`, derived from
/// the manifest's CONTENT rather than trusting the (absent/spoofable)
/// header, so it can never disagree with the body (the blob-GC gate keys on
/// it, #1409 C1):
/// - `Index`  → keep the header if it is already an index media type
///   (preserving the OCI-vs-Docker variant), else the canonical OCI index
///   type, so the gate always excludes it (even an empty index).
/// - `Image`  → keep the header if it is a non-index type, else the canonical
///   OCI image type (an image must never be stored with an index media type,
///   which the gate would wrongly exclude).
/// - `Malformed` → header verbatim; callers must not persist a tag for one.
pub(crate) fn stored_media_type_for(class: &ManifestClass, header: &str) -> String {
    match class {
        ManifestClass::Index if !is_index_content_type(header) => OCI_INDEX_MEDIA_TYPE.to_string(),
        ManifestClass::Image if is_index_content_type(header) => OCI_IMAGE_MEDIA_TYPE.to_string(),
        _ => header.to_string(),
    }
}

/// Parse an OCI image index manifest body and return the list of child
/// manifest digests. Used by both the push handler (to populate
/// `oci_manifest_refs` synchronously) and the startup backfill (to fill
/// in any rows that pre-date this code).
///
/// Returns an empty vec when the body is not parseable as JSON or has no
/// `manifests` array. Callers should treat that as a no-op rather than
/// an error, since a stray non-conformant manifest should not block the
/// rest of GC protection.
pub(crate) fn extract_child_digests(body: &[u8]) -> Vec<String> {
    let json: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    json.get("manifests")
        .and_then(|m| m.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|m| m.get("digest").and_then(|d| d.as_str()))
                .map(|s| s.to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// The `subject` edge of a pushed manifest, extracted once at PUT time and
/// persisted to `oci_manifest_subjects` so the OCI 1.1 Referrers API (#3108)
/// can answer `GET /v2/<name>/referrers/<digest>` without re-parsing stored
/// manifests.
#[derive(Debug, PartialEq)]
pub(crate) struct ManifestSubject {
    /// Digest of the manifest this one refers to (`subject.digest`).
    pub subject_digest: String,
    /// The referrer manifest's own media type (body `mediaType`, falling back
    /// to the stored content type when the field is absent).
    pub media_type: String,
    /// Descriptor `artifactType` per distribution-spec 1.1: the manifest's
    /// `artifactType` field, else `config.mediaType` for image manifests.
    pub artifact_type: Option<String>,
    /// The referrer manifest's `annotations`, copied into the descriptor.
    pub annotations: Option<serde_json::Value>,
}

/// Extract the `subject` edge from a manifest body, if any.
///
/// Returns `None` for bodies without a `subject.digest` string (the common
/// case) and for unparseable JSON — a manifest without a subject is simply
/// not a referrer, never an error.
pub(crate) fn extract_manifest_subject(
    body: &[u8],
    stored_media_type: &str,
) -> Option<ManifestSubject> {
    let json: serde_json::Value = serde_json::from_slice(body).ok()?;
    let subject_digest = json.get("subject")?.get("digest")?.as_str()?.to_string();
    let media_type = json
        .get("mediaType")
        .and_then(|m| m.as_str())
        .unwrap_or(stored_media_type)
        .to_string();
    let artifact_type = json
        .get("artifactType")
        .and_then(|a| a.as_str())
        .map(str::to_string)
        .or_else(|| {
            json.get("config")
                .and_then(|c| c.get("mediaType"))
                .and_then(|m| m.as_str())
                .map(str::to_string)
        });
    let annotations = json.get("annotations").filter(|a| a.is_object()).cloned();
    Some(ManifestSubject {
        subject_digest,
        media_type,
        artifact_type,
        annotations,
    })
}

/// A single (blob_digest, kind) edge extracted from an image manifest.
/// `kind` is `"config"` for the config blob and `"layer"` for each layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlobRef {
    pub digest: String,
    pub kind: &'static str,
}

/// Parse an OCI / Docker *image* manifest body and return the blob edges
/// it pulls in: the single `config.digest` (kind `"config"`) plus every
/// `layers[].digest` (kind `"layer"`). Used by both the push handler (to
/// populate `manifest_blob_refs` synchronously) and the startup backfill
/// (to reconstruct rows for manifests that pre-date this code) for #1635.
///
/// Returns an empty vec when the body is not parseable as JSON or carries
/// no `config`/`layers` blobs. An image *index* (manifest list) has
/// neither a `config` nor a `layers` array -- it lists child manifests
/// under `manifests[]` -- so passing an index body here yields an empty
/// vec. Callers are still expected to gate on [`is_index_content_type`]
/// so index manifests never reach this path, but the empty-vec behaviour
/// makes a stray call harmless.
///
/// Malformed entries (missing or non-string `digest`) are skipped rather
/// than erroring, mirroring [`extract_child_digests`]: a single
/// non-conformant manifest must not block blob-reference recording for
/// the rest of the corpus.
pub fn extract_blob_refs(body: &[u8]) -> Vec<BlobRef> {
    let json: serde_json::Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => return Vec::new(),
    };
    let mut refs = Vec::new();
    if let Some(cfg) = json
        .get("config")
        .and_then(|c| c.get("digest"))
        .and_then(|d| d.as_str())
    {
        refs.push(BlobRef {
            digest: cfg.to_string(),
            kind: "config",
        });
    }
    if let Some(layers) = json.get("layers").and_then(|l| l.as_array()) {
        for layer in layers {
            if let Some(d) = layer.get("digest").and_then(|d| d.as_str()) {
                refs.push(BlobRef {
                    digest: d.to_string(),
                    kind: "layer",
                });
            }
        }
    }
    refs
}

/// Split a slice of [`BlobRef`] into the two parallel column vectors the
/// `UNNEST`-based insert in `record_manifest_blob_refs` binds: the blob
/// digests (`$2::text[]`) and their kinds (`$3::text[]`), index-aligned so
/// row `i` pairs `digests[i]` with `kinds[i]`. Returns `None` when there
/// is nothing to insert (empty input), letting the caller short-circuit
/// the DB round-trip.
///
/// Pure and DB-free so the array-pairing logic is unit-testable without a
/// database (the raw `sqlx::query(sqlx::AssertSqlSafe(&*...)).execute()` is exercised only by the
/// Tier-2 integration tests).
pub(crate) fn blob_refs_to_columns(refs: &[BlobRef]) -> Option<(Vec<String>, Vec<String>)> {
    if refs.is_empty() {
        return None;
    }
    // Split into parallel arrays so a single UNNEST round-trip can pair
    // each blob digest with its kind, all against the constant
    // manifest_digest / repo_id.
    let blob_digests: Vec<String> = refs.iter().map(|r| r.digest.clone()).collect();
    let kinds: Vec<String> = refs.iter().map(|r| r.kind.to_string()).collect();
    Some((blob_digests, kinds))
}

/// Whether a string is safe to emit verbatim as an HTTP header value. A
/// manifest `mediaType` sniffed from the (attacker-controlled) body must pass
/// this before it becomes the `Content-Type` header, or building the response
/// would panic on an invalid header byte (e.g. an embedded newline).
fn is_header_safe(value: &str) -> bool {
    axum::http::HeaderValue::from_str(value).is_ok()
}

/// Sniff the `mediaType` of a manifest out of its JSON body, if present and
/// usable as a header value. Returns `None` for non-JSON bodies, a
/// missing/blank `mediaType`, or a value that is not a valid header.
pub(crate) fn sniff_manifest_media_type(body: &[u8]) -> Option<String> {
    OciHandler::parse_manifest(body)
        .ok()
        .and_then(|manifest| manifest.media_type)
        .map(|media_type| media_type.trim().to_string())
        .filter(|media_type| !media_type.is_empty() && is_header_safe(media_type))
}

/// Decide the media type to serve for a manifest body. Prefers an explicit
/// stored value (`oci_tags.manifest_content_type`), falls back to sniffing the
/// body's `mediaType`, and finally to the OCI image-manifest default. An
/// untagged manifest served content-addressably has no stored content type, so
/// the body sniff is what gives it a correct media type.
pub(crate) fn resolve_manifest_content_type(stored: Option<&str>, body: &[u8]) -> String {
    if let Some(stored) = stored {
        let stored = stored.trim();
        if !stored.is_empty() && is_header_safe(stored) {
            return stored.to_string();
        }
    }
    sniff_manifest_media_type(body).unwrap_or_else(|| media_types::OCI_MANIFEST.to_string())
}

/// True when a manifest reference is a tag rather than a digest
/// (`sha256:...`). Same filter as the tags/list handler and the
/// `docker_tag` grouping query (`POSITION(':' IN tag) = 0`): OCI tag
/// grammar (`[a-zA-Z0-9_][a-zA-Z0-9._-]*`) can never contain `:`.
pub(crate) fn oci_reference_is_tag(reference: &str) -> bool {
    !reference.contains(':')
}

/// A descriptor's declared `size`, when present and an integer.
pub(crate) fn descriptor_size(descriptor: &serde_json::Value) -> Option<i64> {
    descriptor.get("size").and_then(|s| s.as_i64())
}

/// The config and layer descriptors of an image manifest (empty for an
/// index, whose children are sized by their own manifests).
pub(crate) fn image_descriptors(manifest: &serde_json::Value) -> Vec<&serde_json::Value> {
    manifest
        .get("config")
        .into_iter()
        .chain(
            manifest
                .get("layers")
                .and_then(|l| l.as_array())
                .into_iter()
                .flatten(),
        )
        .collect()
}

/// Total image size derived from a manifest body: `config.size` plus the sum
/// of `layers[].size`, falling back to the body length when the body is not
/// JSON. Shared by the live manifest-PUT path and the migration importer
/// (#2676) so both size the artifact/catalog rows identically.
///
/// The sizes are client- or upstream-declared, so a negative size counts as
/// zero and the sum saturates (#4422): a forged descriptor must never drive
/// the row negative, which would zero the repository's usage ledger.
pub(crate) fn manifest_total_size(body: &[u8]) -> i64 {
    if let Ok(manifest_json) = serde_json::from_slice::<serde_json::Value>(body) {
        image_descriptors(&manifest_json)
            .iter()
            .map(|d| descriptor_size(d).unwrap_or(0).max(0))
            .fold(0i64, i64::saturating_add)
    } else {
        body.len() as i64
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_manifest_path() {
        let info = OciHandler::parse_path("v2/library/nginx/manifests/latest").unwrap();
        assert_eq!(info.name, "library/nginx");
        assert!(matches!(info.operation, OciOperation::Manifest));
        assert_eq!(info.reference, Some("latest".to_string()));
    }

    #[test]
    fn test_parse_blob_path() {
        let info = OciHandler::parse_path(
            "v2/myrepo/myimage/blobs/sha256:abc123def456abc123def456abc123def456abc123def456abc123def456abc1",
        )
        .unwrap();
        assert_eq!(info.name, "myrepo/myimage");
        assert!(matches!(info.operation, OciOperation::Blob));
        assert!(info.digest.is_some());
    }

    #[test]
    fn test_parse_upload_path() {
        let info = OciHandler::parse_path("v2/library/nginx/blobs/uploads/upload-id-123").unwrap();
        assert_eq!(info.name, "library/nginx");
        assert!(matches!(info.operation, OciOperation::BlobUpload));
        assert_eq!(info.reference, Some("upload-id-123".to_string()));
    }

    #[test]
    fn test_validate_digest() {
        // Valid SHA256
        assert!(OciHandler::validate_digest(
            "sha256:abc123def456abc123def456abc123def456abc123def456abc123def456abc1"
        )
        .is_ok());

        // Invalid length
        assert!(OciHandler::validate_digest("sha256:abc123").is_err());

        // Invalid algorithm
        assert!(OciHandler::validate_digest("md5:abc123").is_err());
    }

    #[test]
    fn test_parse_path_invalid_no_v2() {
        let result = OciHandler::parse_path("library/nginx/manifests/latest");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_path_invalid_too_short() {
        let result = OciHandler::parse_path("v2/");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_path_missing_operation() {
        let result = OciHandler::parse_path("v2/library/nginx");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_path_tag_list() {
        let info = OciHandler::parse_path("v2/library/nginx/tags/list").unwrap();
        assert_eq!(info.name, "library/nginx");
        assert!(matches!(info.operation, OciOperation::TagList));
    }

    #[test]
    fn test_parse_path_leading_slash() {
        let info = OciHandler::parse_path("/v2/library/nginx/manifests/latest").unwrap();
        assert_eq!(info.name, "library/nginx");
        assert!(matches!(info.operation, OciOperation::Manifest));
        assert_eq!(info.reference, Some("latest".to_string()));
    }

    #[test]
    fn test_parse_path_blob_upload_without_id() {
        // Trailing slash creates an empty string part which becomes the upload_id
        let info = OciHandler::parse_path("v2/myimage/blobs/uploads/").unwrap();
        assert_eq!(info.name, "myimage");
        assert!(matches!(info.operation, OciOperation::BlobUpload));
        assert_eq!(info.reference, Some("".to_string()));
    }

    #[test]
    fn test_parse_path_nested_name() {
        let info = OciHandler::parse_path("v2/org/team/project/image/manifests/v1.0").unwrap();
        assert_eq!(info.name, "org/team/project/image");
        assert!(matches!(info.operation, OciOperation::Manifest));
        assert_eq!(info.reference, Some("v1.0".to_string()));
    }

    #[test]
    fn test_validate_digest_sha512_valid() {
        let hex = "a".repeat(128);
        let digest = format!("sha512:{}", hex);
        assert!(OciHandler::validate_digest(&digest).is_ok());
    }

    #[test]
    fn test_validate_digest_sha512_invalid_length() {
        let hex = "a".repeat(100);
        let digest = format!("sha512:{}", hex);
        assert!(OciHandler::validate_digest(&digest).is_err());
    }

    #[test]
    fn test_validate_digest_non_hex_characters() {
        let hex = "g".repeat(64);
        let digest = format!("sha256:{}", hex);
        assert!(OciHandler::validate_digest(&digest).is_err());
    }

    #[test]
    fn test_validate_digest_no_colon() {
        assert!(OciHandler::validate_digest("sha256abc123").is_err());
    }

    #[test]
    fn test_validate_digest_multiple_colons() {
        assert!(OciHandler::validate_digest("sha256:abc:123").is_err());
    }

    #[test]
    fn test_parse_manifest_valid() {
        let manifest_json = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
            "config": {
                "mediaType": "application/vnd.docker.container.image.v1+json",
                "digest": "sha256:abc123",
                "size": 1234
            },
            "layers": [
                {
                    "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                    "digest": "sha256:def456",
                    "size": 5678
                }
            ]
        });
        let content = serde_json::to_vec(&manifest_json).unwrap();
        let manifest = OciHandler::parse_manifest(&content).unwrap();
        assert_eq!(manifest.schema_version, 2);
        assert_eq!(manifest.layers.len(), 1);
        assert!(manifest.config.is_some());
    }

    #[test]
    fn test_parse_manifest_invalid_json() {
        let result = OciHandler::parse_manifest(b"not json");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_manifest_minimal() {
        let manifest_json = serde_json::json!({
            "schemaVersion": 1,
        });
        let content = serde_json::to_vec(&manifest_json).unwrap();
        let manifest = OciHandler::parse_manifest(&content).unwrap();
        assert_eq!(manifest.schema_version, 1);
        assert!(manifest.config.is_none());
        assert!(manifest.layers.is_empty());
    }

    #[test]
    fn test_oci_handler_default() {
        let handler = OciHandler;
        assert_eq!(handler.format(), RepositoryFormat::Docker);
    }

    #[test]
    fn test_media_type_constants() {
        assert_eq!(
            media_types::MANIFEST_V2,
            "application/vnd.docker.distribution.manifest.v2+json"
        );
        assert_eq!(
            media_types::OCI_MANIFEST,
            "application/vnd.oci.image.manifest.v1+json"
        );
        assert_eq!(
            media_types::OCI_INDEX,
            "application/vnd.oci.image.index.v1+json"
        );
        assert_eq!(
            media_types::CONFIG,
            "application/vnd.docker.container.image.v1+json"
        );
    }

    #[test]
    fn test_oci_handler_format_key() {
        let handler = OciHandler::new();
        assert_eq!(handler.format_key(), "docker");
    }

    #[test]
    fn test_oci_handler_is_not_wasm_plugin() {
        let handler = OciHandler::new();
        assert!(!handler.is_wasm_plugin());
    }
}
