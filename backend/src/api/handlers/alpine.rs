//! Alpine/APK repository API handlers.
//!
//! Implements the endpoints required for `apk` package management.
//!
//! Routes are mounted at `/alpine/{repo_key}/...`:
//!   GET  /alpine/{repo_key}/{branch}/{repository}/{arch}/APKINDEX.tar.gz  - Package index
//!   GET  /alpine/{repo_key}/{branch}/{repository}/{arch}/{filename}.apk   - Download package
//!   PUT  /alpine/{repo_key}/{branch}/{repository}/{arch}/{filename}.apk   - Upload package
//!   POST /alpine/{repo_key}/upload                                        - Upload package (alternative)

use crate::api::handlers::upload_body::UploadBody;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Extension;
use axum::Router;
use base64::Engine as _;
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use futures::StreamExt as _;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use std::io::Read;
use tracing::info;

use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::middleware::auth::{require_auth_basic_scope, AuthExtension};
use crate::api::SharedState;
use crate::models::repository::RepositoryType;
use crate::services::signing_service::SigningService;
use crate::storage::StorageBackend;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // APKINDEX endpoint
        .route(
            "/:repo_key/:branch/:repository/:arch/APKINDEX.tar.gz",
            get(apk_index),
        )
        // Package download and upload
        .route(
            "/:repo_key/:branch/:repository/:arch/:filename",
            get(download_package).put(upload_package_put),
        )
        // Alternative upload endpoint
        .route("/:repo_key/upload", post(upload_package_post))
        // Public key endpoint for signature verification. The filename is the
        // one apk derives from the `.SIGN.RSA256.` tar entry and looks up in
        // `/etc/apk/keys/`, so both come from the same constant.
        .route(
            &format!("/:repo_key/:branch/keys/{APK_SIGNING_KEY_FILENAME}"),
            get(public_key),
        )
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_alpine_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(db, repo_key, &["alpine", "apk"], "an Alpine").await
}

// ---------------------------------------------------------------------------
// APK filename parsing
// ---------------------------------------------------------------------------

/// Whether a string is usable as an APKINDEX package name or version.
///
/// APKINDEX is a line-oriented `key:value` format with no quoting or escaping,
/// so any character outside this set — a newline above all — would let the value
/// terminate its own field and forge further index entries. Path parameters are
/// percent-decoded before they reach the handler, so `%0A` in an upload URL
/// arrives here as a real newline; the guard is what keeps it out of the index.
///
/// The set is what apk itself produces: every one of the ~25k package names and
/// versions in Alpine v3.21 `main` and `community` matches it.
fn is_valid_apk_name_or_version(value: &str) -> bool {
    !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-'))
}

/// Parse an APK filename into (name, version).
/// Expected format: `{name}-{version}.apk`
/// Version starts at the first hyphen followed by a digit.
///
/// Both halves are charset-validated ([`is_valid_apk_name_or_version`]); a
/// filename that would yield a name or version the APKINDEX cannot represent
/// unambiguously is rejected outright rather than parsed into one.
///
/// Examples:
///   curl-8.5.0-r0.apk   -> ("curl", "8.5.0-r0")
///   my-app-1.2.3-r1.apk -> ("my-app", "1.2.3-r1")
fn parse_apk_filename(filename: &str) -> Option<(String, String)> {
    let stem = filename.strip_suffix(".apk")?;

    // Find version boundary: first hyphen followed by a digit
    let chars: Vec<char> = stem.chars().collect();
    for i in 1..chars.len() {
        if chars[i - 1] == '-' && chars[i].is_ascii_digit() {
            let name = &stem[..i - 1];
            let version = &stem[i..];
            if is_valid_apk_name_or_version(name) && is_valid_apk_name_or_version(version) {
                return Some((name.to_string(), version.to_string()));
            }
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Artifact query helper
// ---------------------------------------------------------------------------

#[allow(dead_code)]
struct AlpineArtifact {
    id: uuid::Uuid,
    path: String,
    name: String,
    version: Option<String>,
    size_bytes: i64,
    checksum_sha256: String,
    storage_key: String,
    metadata: Option<serde_json::Value>,
}

async fn list_alpine_artifacts(
    db: &PgPool,
    repo_id: uuid::Uuid,
    branch: &str,
    repository: &str,
    arch: &str,
) -> Result<Vec<AlpineArtifact>, Response> {
    let path_prefix = super::escape_path_prefix(&[branch, repository, arch]);
    let rows = sqlx::query!(
        r#"
        SELECT a.id, a.path, a.name, a.version, a.size_bytes, a.checksum_sha256,
               a.storage_key, am.metadata as "metadata?"
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND a.path LIKE $2 || '%' ESCAPE '\'
        ORDER BY a.name, a.created_at DESC
        "#,
        repo_id,
        path_prefix
    )
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    Ok(rows
        .into_iter()
        .map(|r| AlpineArtifact {
            id: r.id,
            path: r.path,
            name: r.name,
            version: r.version,
            size_bytes: r.size_bytes,
            checksum_sha256: r.checksum_sha256,
            storage_key: r.storage_key,
            metadata: r.metadata,
        })
        .collect())
}

// ---------------------------------------------------------------------------
// .apk package parsing
// ---------------------------------------------------------------------------

/// Maximum inflated size accepted for an `.apk` segment while looking for the
/// control segment. The control segment only carries `.PKGINFO` plus install
/// scripts, so anything bigger is not one; the cap keeps a crafted upload from
/// exhausting memory here.
const APK_MAX_SEGMENT_INFLATED_BYTES: usize = 4 * 1024 * 1024;

/// How much of a stored `.apk` the index backfill reads to find the control
/// segment.
///
/// An apk v2 package is `[signature segment] control segment data segment`, so
/// everything the index needs sits at the front and the (potentially multi-GB)
/// data segment never has to be fetched. Reading only this window is what keeps
/// an index request from pulling whole packages into memory: uploads are capped
/// by `MAX_UPLOAD_SIZE` (10 GB by default), not by anything this handler
/// controls.
///
/// A package whose control segment does not fit in the window is recorded as
/// [`APK_PARSE_TRUNCATED_FIELD`] rather than as unreadable: the reader stopped
/// early, which says nothing about the bytes it never saw. Widening this window
/// retries those artifacts automatically.
const APK_BACKFILL_HEAD_BYTES: usize = 1024 * 1024;

/// Maximum number of artifacts whose bytes a single index request will read.
///
/// The backfill is opportunistic and persists per artifact, so a repository with
/// more unindexed packages than this simply finishes over the next few index
/// requests instead of turning one request into an unbounded sequential fetch.
const APK_BACKFILL_MAX_PER_REQUEST: usize = 32;

/// Version of the `.apk` parser whose verdict is recorded by
/// [`APK_PARSE_FAILED_FIELD`].
///
/// Bump this whenever the parser learns to read packages it previously could
/// not — an apk v3 reader, a wider [`APK_BACKFILL_HEAD_BYTES`] window — and every
/// artifact marked unreadable by an older parser is retried automatically.
const APK_PARSER_VERSION: i64 = 1;

/// Metadata field recording that a parser gave up on an artifact's bytes.
///
/// Holds the [`APK_PARSER_VERSION`] that failed, not a bare boolean, so the
/// marker suppresses re-reads only for the parser that already saw those exact
/// bytes. Also makes the skipped population queryable:
/// `SELECT ... WHERE metadata ? 'apk_parse_failed'`.
///
/// Only written when the parser read the object to its end — see
/// [`APK_PARSE_TRUNCATED_FIELD`] for the case where it did not.
const APK_PARSE_FAILED_FIELD: &str = "apk_parse_failed";

/// Metadata field recording that the head window filled before the parser found
/// the control segment.
///
/// Distinct from [`APK_PARSE_FAILED_FIELD`] because it is not a verdict on the
/// bytes: the reader stopped at [`APK_BACKFILL_HEAD_BYTES`] and the package may
/// well be a good one that simply carries its control segment further in. It
/// still has to be recorded, or the artifact is re-fetched on every index
/// request — the anonymous, unmetered re-read this backfill is bounded to avoid.
///
/// Holds the window that proved too small rather than a bare boolean, so
/// widening [`APK_BACKFILL_HEAD_BYTES`] retries these artifacts on its own, the
/// way bumping [`APK_PARSER_VERSION`] retries a parse failure. Queryable the same
/// way: `SELECT ... WHERE metadata ? 'apk_parse_truncated'`.
const APK_PARSE_TRUNCATED_FIELD: &str = "apk_parse_truncated";

/// Version of the set of `.PKGINFO`-derived index fields an artifact's metadata
/// carries, recorded under [`APK_INDEX_FIELDS_FIELD`] whenever a package is
/// parsed (at upload and by the backfill).
///
/// Metadata written before the marker existed is version 1: the checksum, sizes,
/// the descriptive fields, `depends` and `provides`. Version 2 adds the package's
/// own identity (`pkgname`/`pkgver`), `provider_priority` (`k:`) and `install_if`
/// (`i:`) (#5254).
///
/// Bump this whenever [`apk_info_metadata_fields`] learns a new field the index
/// needs: every artifact indexed with an older field set is then re-read once by
/// the backfill, under the same per-request cap and failure markers as an
/// unindexed one, so already-stored packages pick the field up without a
/// re-upload.
const APK_INDEX_FIELDS_VERSION: i64 = 2;

/// Metadata field holding the [`APK_INDEX_FIELDS_VERSION`] an artifact's index
/// fields were derived with. Queryable like the other markers:
/// `SELECT ... WHERE (metadata->>'apk_index_fields')::int < 2`.
const APK_INDEX_FIELDS_FIELD: &str = "apk_index_fields";

/// Number of leading gzip segments searched for `.PKGINFO`. An apk v2 package is
/// `[signature segment] control segment data segment`, so the control segment is
/// always one of the first two — the same assumption apk-tools makes. Stopping
/// there also means the (potentially huge) data segment is never inflated.
const APK_MAX_SEGMENTS_SCANNED: usize = 2;

/// Fields read out of an `.apk` `.PKGINFO`.
#[derive(Debug, Default, Clone, PartialEq)]
struct ApkPkgInfo {
    /// The package's own name (`pkgname`), the APKINDEX `P:` field.
    name: Option<String>,
    /// The package's own version (`pkgver`), the APKINDEX `V:` field.
    version: Option<String>,
    /// Uncompressed size of the installed files (`size`), the APKINDEX `I:` field.
    installed_size: Option<i64>,
    description: Option<String>,
    url: Option<String>,
    license: Option<String>,
    origin: Option<String>,
    maintainer: Option<String>,
    build_time: Option<i64>,
    commit: Option<String>,
    depends: Vec<String>,
    provides: Vec<String>,
    /// `provider_priority`, the APKINDEX `k:` field: which of several packages
    /// providing the same name apk picks when none is named explicitly.
    provider_priority: Option<u16>,
    /// `install_if`, the APKINDEX `i:` field: the packages whose joint presence
    /// auto-installs this one (`-doc`, `-openrc`, `-bash-completion`, ...).
    install_if: Vec<String>,
}

/// What the index generator needs from an uploaded `.apk`.
#[derive(Debug, Clone, PartialEq)]
struct ApkPackageInfo {
    /// apk-native package checksum for the APKINDEX `C:` field.
    checksum: String,
    pkginfo: ApkPkgInfo,
}

/// Inflate one gzip member from the front of `data`.
///
/// Returns how many *compressed* bytes the member occupies along with its
/// inflated contents. An `.apk` is a run of concatenated gzip members and the
/// apk-native checksum is taken over the raw compressed bytes of one of them,
/// so the exact member length matters.
fn read_gzip_member(data: &[u8]) -> Option<(usize, Vec<u8>)> {
    let mut decoder = flate2::bufread::GzDecoder::new(data);
    let mut inflated = Vec::new();
    {
        // Uploaded packages are untrusted input: bound the inflated size rather
        // than reading the member to its end unconditionally.
        let mut capped = Read::take(&mut decoder, APK_MAX_SEGMENT_INFLATED_BYTES as u64 + 1);
        capped.read_to_end(&mut inflated).ok()?;
    }
    if inflated.len() > APK_MAX_SEGMENT_INFLATED_BYTES {
        return None;
    }
    // `GzDecoder` stops at the end of a single member, so whatever it left in the
    // inner reader marks the member boundary.
    let remaining = decoder.into_inner();
    let consumed = data.len().checked_sub(remaining.len())?;
    if consumed == 0 {
        return None;
    }
    Some((consumed, inflated))
}

/// Read `.PKGINFO` out of an inflated control-segment tar.
fn pkginfo_from_tar(inflated: &[u8]) -> Option<String> {
    let mut archive = tar::Archive::new(inflated);
    for entry in archive.entries().ok()? {
        let mut entry = entry.ok()?;
        let is_pkginfo = entry
            .path()
            .map(|p| p.ends_with(".PKGINFO"))
            .unwrap_or(false);
        if is_pkginfo {
            let mut buf = Vec::new();
            entry.read_to_end(&mut buf).ok()?;
            return Some(String::from_utf8_lossy(&buf).into_owned());
        }
    }
    None
}

/// Locate the control segment of an `.apk`: the gzip member whose tar holds
/// `.PKGINFO`. Returns its raw compressed bytes together with the `.PKGINFO` text.
fn apk_control_segment(data: &[u8]) -> Option<(&[u8], String)> {
    let mut offset = 0usize;
    for _ in 0..APK_MAX_SEGMENTS_SCANNED {
        if offset >= data.len() {
            break;
        }
        let (len, inflated) = read_gzip_member(&data[offset..])?;
        if let Some(pkginfo) = pkginfo_from_tar(&inflated) {
            return Some((&data[offset..offset + len], pkginfo));
        }
        offset += len;
    }
    None
}

/// Compute the apk-native package checksum: `Q1` + base64(SHA1(control segment)).
///
/// apk-tools stores this in the index `C:` field and recomputes it from the
/// downloaded package to identify it. The digest is taken over the raw
/// *compressed* bytes of the control segment (gzip header and trailer included),
/// which is what `apk index` produces for the same package.
fn apk_control_checksum(control_segment: &[u8]) -> String {
    let mut hasher = sha1::Sha1::new();
    sha1::Digest::update(&mut hasher, control_segment);
    let digest = sha1::Digest::finalize(hasher);
    format!(
        "Q1{}",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

/// Parse the `key = value` lines of an `.apk` `.PKGINFO`.
fn parse_pkginfo(text: &str) -> ApkPkgInfo {
    let mut info = ApkPkgInfo::default();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if value.is_empty() {
            continue;
        }

        match key {
            "pkgname" => info.name = Some(value.to_string()),
            "pkgver" => info.version = Some(value.to_string()),
            "size" => info.installed_size = value.parse().ok(),
            "pkgdesc" => info.description = Some(value.to_string()),
            "url" => info.url = Some(value.to_string()),
            "license" => info.license = Some(value.to_string()),
            "origin" => info.origin = Some(value.to_string()),
            "maintainer" => info.maintainer = Some(value.to_string()),
            "builddate" => info.build_time = value.parse().ok(),
            "commit" => info.commit = Some(value.to_string()),
            // `depend`/`provides` may each appear multiple times; APKINDEX joins
            // them into a single space-separated field.
            "depend" => info.depends.push(value.to_string()),
            "provides" => info.provides.push(value.to_string()),
            // apk-tools keeps this as an unsigned 16-bit value and leaves `k:`
            // out when it is 0; anything it could not store is ignored here too.
            "provider_priority" => info.provider_priority = value.parse().ok(),
            // abuild writes `install_if` as ONE line of whitespace-separated
            // dependencies (`install_if = docs 7zip=26.01-r0`), and apk-tools
            // appends a repeated line rather than replacing it, so each entry is
            // collected on its own and the index joins them with single spaces.
            "install_if" => info
                .install_if
                .extend(value.split_whitespace().map(str::to_string)),
            // `replaces` is deliberately not read: `apk index` does not emit it
            // (no upstream APKINDEX carries an `r:` line).
            _ => {}
        }
    }

    info
}

/// Parse an uploaded `.apk` into the metadata the APKINDEX needs.
///
/// Returns `None` when the bytes are not a readable apk v2 package (no control
/// segment); callers treat that as "no index metadata" rather than an error.
fn parse_apk_package(data: &[u8]) -> Option<ApkPackageInfo> {
    let (control_segment, pkginfo_text) = apk_control_segment(data)?;
    Some(ApkPackageInfo {
        checksum: apk_control_checksum(control_segment),
        pkginfo: parse_pkginfo(&pkginfo_text),
    })
}

// ---------------------------------------------------------------------------
// APKINDEX generation
// ---------------------------------------------------------------------------

/// Generate APKINDEX text content from artifact entries.
///
/// Each package entry has the format:
/// ```text
/// C:<apk checksum: Q1 + base64(SHA1(control segment))>
/// P:<pkgname>
/// V:<version>
/// A:<arch>
/// S:<size on disk>
/// I:<installed_size>
/// T:<description>
/// U:<url>
/// L:<license>
/// o:<origin>
/// m:<maintainer>
/// t:<build time>
/// c:<commit>
/// k:<provider priority>
/// D:<dependencies>
/// p:<provides>
/// i:<install_if>
///
/// ```
///
/// The order is the one `apk index` writes (`C P V A S I T U L o m t c k D p i`,
/// checked against Alpine v3.24 `main`); the optional fields are left out when
/// the package does not carry them, as apk-tools does.
///
/// Entries without a stored apk checksum are skipped: apk-tools rejects an index
/// it cannot parse a `C:` value from, so emitting such an entry would make the
/// whole repository unusable instead of just that one package. Entries whose name
/// or version cannot be represented in the index unambiguously are skipped for
/// the same reason — see [`is_valid_apk_name_or_version`].
fn generate_apkindex_text(artifacts: &[AlpineArtifact], arch: &str) -> String {
    let mut text = String::new();

    for artifact in artifacts {
        let (name, version) = apk_index_identity(artifact);

        let description = artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get("description"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let url = artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get("url"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let license = artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get("license"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let depends = artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get("depends"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        // A name or version outside the index charset would end its own line and
        // let the rest be read as further index fields, so the entry is left out
        // rather than emitted. Uploads are rejected on the same rule
        // (`parse_apk_filename`); this also covers rows stored before that gate
        // and the metadata-supplied values, which do not come through it.
        if !is_valid_apk_name_or_version(&name) || !is_valid_apk_name_or_version(&version) {
            tracing::warn!(
                artifact_id = %artifact.id,
                path = %artifact.path,
                "skipping Alpine package whose name or version is not representable in an APKINDEX"
            );
            continue;
        }

        // The `C:` value is the apk-native package checksum recorded at upload
        // (`Q1` + base64(SHA1(control segment))). Without it apk-tools cannot key
        // the entry, so leave the package out of the index rather than emitting
        // something it will reject. Checked before the other metadata so an
        // artifact that predates the checksum reports the reason it is skipped.
        let Some(checksum) = artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get("apk_checksum"))
            .and_then(|v| v.as_str())
            .filter(|c| !c.is_empty())
        else {
            tracing::warn!(
                artifact_id = %artifact.id,
                path = %artifact.path,
                "skipping Alpine package with no apk checksum in metadata"
            );
            continue;
        };

        // `I:` is what apk allocates for the package's files. Emitting 0 for a
        // package that has a checksum would let apk install it as empty, so a
        // missing installed size is treated like a missing checksum: skip the
        // entry rather than publish one that silently unpacks to nothing.
        let Some(installed_size) = artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get("installed_size"))
            .and_then(|v| v.as_u64())
        else {
            tracing::warn!(
                artifact_id = %artifact.id,
                path = %artifact.path,
                "skipping Alpine package with no installed size in metadata"
            );
            continue;
        };

        text.push_str(&format!("C:{}\n", checksum));
        text.push_str(&format!("P:{}\n", name));
        text.push_str(&format!("V:{}\n", version));
        text.push_str(&format!("A:{}\n", arch));
        text.push_str(&format!("S:{}\n", artifact.size_bytes));
        text.push_str(&format!("I:{}\n", installed_size));
        text.push_str(&format!("T:{}\n", description));
        text.push_str(&format!("U:{}\n", url));
        text.push_str(&format!("L:{}\n", license));
        push_optional_field(&mut text, 'o', artifact.metadata.as_ref(), "origin");
        push_optional_field(&mut text, 'm', artifact.metadata.as_ref(), "maintainer");
        if let Some(build_time) = artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get("build_time"))
            .and_then(|v| v.as_i64())
        {
            text.push_str(&format!("t:{}\n", build_time));
        }
        push_optional_field(&mut text, 'c', artifact.metadata.as_ref(), "commit");
        // apk-tools omits `k:` for the default priority of 0.
        if let Some(priority) = artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get("provider_priority"))
            .and_then(|v| v.as_u64())
            .filter(|p| *p > 0)
        {
            text.push_str(&format!("k:{}\n", priority));
        }
        if !depends.is_empty() {
            text.push_str(&format!("D:{}\n", depends));
        }
        push_optional_field(&mut text, 'p', artifact.metadata.as_ref(), "provides");
        push_optional_field(&mut text, 'i', artifact.metadata.as_ref(), "install_if");
        text.push('\n');
    }

    text
}

/// The `(P:, V:)` an artifact is indexed under.
///
/// The package's own `.PKGINFO` `pkgname`/`pkgver` win whenever they have been
/// parsed (recorded as `pkgname`/`pkgver` by [`apk_info_metadata_fields`]):
/// that is the identity `apk index` uses and the one apk resolves dependencies
/// against. Without them, the upload-time `name`/`version` metadata, then the
/// `{name}-{version}.apk` file name, and only last the `artifacts` columns —
/// which an upload through the generic endpoint fills positionally from the
/// path (`v3.24` / `main` for `v3.24/main/x86_64/nginx-1.30.6-r0.apk`, #5254),
/// so they are the least trustworthy source.
fn apk_index_identity(artifact: &AlpineArtifact) -> (String, String) {
    let meta_str = |key: &str| {
        artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get(key))
            .and_then(|v| v.as_str())
            .filter(|v| !v.is_empty())
    };

    if let (Some(name), Some(version)) = (meta_str("pkgname"), meta_str("pkgver")) {
        return (name.to_string(), version.to_string());
    }
    if let Some(name) = meta_str("name") {
        let version = meta_str("version")
            .or(artifact.version.as_deref())
            .unwrap_or("0");
        return (name.to_string(), version.to_string());
    }
    let filename = artifact.path.rsplit('/').next().unwrap_or(&artifact.path);
    if let Some(identity) = parse_apk_filename(filename) {
        return identity;
    }
    (
        artifact.name.clone(),
        artifact.version.clone().unwrap_or_else(|| "0".to_string()),
    )
}

/// The package identity a parsed `.PKGINFO` declares, when it declares one the
/// index can carry: both `pkgname` and `pkgver` present and inside the APKINDEX
/// charset ([`is_valid_apk_name_or_version`]).
fn apk_package_identity(info: &ApkPkgInfo) -> Option<(&str, &str)> {
    let name = info.name.as_deref()?;
    let version = info.version.as_deref()?;
    (is_valid_apk_name_or_version(name) && is_valid_apk_name_or_version(version))
        .then_some((name, version))
}

/// Append `<key>:<value>` for a non-empty string field of the artifact metadata.
fn push_optional_field(
    text: &mut String,
    key: char,
    metadata: Option<&serde_json::Value>,
    field: &str,
) {
    if let Some(value) = metadata
        .and_then(|m| m.get(field))
        .and_then(|v| v.as_str())
        .filter(|v| !v.is_empty())
    {
        text.push_str(&format!("{}:{}\n", key, value));
    }
}

/// Filename of the public key apk must have in `/etc/apk/keys/` to verify our
/// index, and therefore the suffix of the signature tar entry: apk derives
/// the key file to load from everything after the [`APK_SIGNATURE_PREFIX`].
/// Must stay identical to the filename served by the `public_key` route.
const APK_SIGNING_KEY_FILENAME: &str = "artifact-keeper.rsa.pub";

/// Prefix of the index signature tar entry. `RSA256` tells apk to verify an
/// RSA PKCS#1 v1.5 signature over SHA-256, which apk-tools reads since 2.7.0
/// (Alpine 3.6). Must match the digest `SigningService::sign_apk_index` uses
/// (#6813).
const APK_SIGNATURE_PREFIX: &str = ".SIGN.RSA256.";

/// Tar block size. Every tar entry is a 512-byte header followed by its content
/// zero-padded up to a multiple of this.
const TAR_BLOCK_SIZE: usize = 512;

/// Bytes of zero padding that follow `content_len` bytes of tar entry content.
fn tar_block_padding(content_len: usize) -> usize {
    (TAR_BLOCK_SIZE - content_len % TAR_BLOCK_SIZE) % TAR_BLOCK_SIZE
}

/// Build the 512-byte tar header for one entry of an apk index archive.
///
/// A bare GNU header defaults to a NUL typeflag; apk-tools only accepts entries
/// that are marked as regular files.
fn apk_tar_header(path: &str, size: usize, mtime: u64) -> std::io::Result<tar::Header> {
    let mut header = tar::Header::new_gnu();
    header.set_path(path)?;
    header.set_size(size as u64);
    header.set_mode(0o644);
    header.set_mtime(mtime);
    header.set_entry_type(tar::EntryType::Regular);
    header.set_cksum();
    Ok(header)
}

/// Build the **index segment**: a complete gzip stream wrapping a tar that
/// holds the single `APKINDEX` entry.
///
/// These exact compressed bytes are what an apk index signature covers
/// (see [`build_apk_signature_segment`]) and what is served verbatim when the
/// repository has no signing key, so the bytes must not be rebuilt between
/// signing and serving.
fn build_apkindex_segment(apkindex_text: &str, mtime: u64) -> std::io::Result<Vec<u8>> {
    let content = apkindex_text.as_bytes();
    let header = apk_tar_header("APKINDEX", content.len(), mtime)?;

    let mut tar_builder = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
    tar_builder.append(&header, content)?;
    // `into_inner` finishes the tar, appending the end-of-archive blocks that a
    // normal `apk index` output carries.
    tar_builder.into_inner()?.finish()
}

/// Build the **signature segment**: the leading gzip stream that carries the
/// RSA signature over an index segment.
///
/// apk's `.SIGN.RSA*` contract, as implemented by `abuild-sign` and apk-tools'
/// `apk_sign_ctx_*` multipart gzip reader, is *not* "an extra file inside the
/// index tar". A signed `APKINDEX.tar.gz` is a concatenation of two independent
/// gzip streams:
///
/// ```text
///   [gzip stream 1]  tar: `.SIGN.RSA256.<pubkey filename>` = raw RSA signature
///   [gzip stream 2]  tar: `APKINDEX` (+ end-of-archive blocks)
/// ```
///
/// Three details are load-bearing, and getting any of them wrong yields the
/// `BAD signature` that #3021 reported:
///
/// * The signature covers the **compressed** bytes of stream 2 exactly as
///   served — apk digests each gzip segment's raw input, not its inflated
///   contents. (`abuild-sign` correspondingly signs the whole unsigned
///   `APKINDEX.tar.gz` file.)
/// * The digest is the one the entry name's infix selects, **SHA-256** for
///   `RSA256`. That is handled by `SigningService::sign_apk_index`.
/// * The signature tar is **cut**: it ends immediately after the padded entry,
///   with no end-of-archive blocks (`abuild-tar --cut`). The zero blocks would
///   terminate apk's tar reader before it ever reached the index entry.
fn build_apk_signature_segment(signature: &[u8], mtime: u64) -> std::io::Result<Vec<u8>> {
    let entry_name = format!("{APK_SIGNATURE_PREFIX}{APK_SIGNING_KEY_FILENAME}");
    let header = apk_tar_header(&entry_name, signature.len(), mtime)?;

    let mut tar = Vec::with_capacity(TAR_BLOCK_SIZE * 2 + signature.len());
    tar.extend_from_slice(&header.as_bytes()[..]);
    tar.extend_from_slice(signature);
    tar.resize(tar.len() + tar_block_padding(signature.len()), 0);

    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    std::io::Write::write_all(&mut encoder, &tar)?;
    encoder.finish()
}

/// Assemble the served `APKINDEX.tar.gz` from an already-built index segment
/// and, when the repository signs, a signature over *those* bytes.
///
/// Concatenation order matters: apk reads the signature segment first and
/// verifies it against everything that follows.
fn assemble_apkindex(index_segment: Vec<u8>, signature_segment: Option<Vec<u8>>) -> Vec<u8> {
    match signature_segment {
        Some(mut out) => {
            out.extend_from_slice(&index_segment);
            out
        }
        None => index_segment,
    }
}

/// Current wall-clock seconds, for tar entry mtimes.
fn tar_mtime_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Map an archive-construction failure onto a 500 response.
///
/// `what` is a fixed internal literal and is safe to name; the `io::Error`
/// itself carries errno and whatever path the wrapping layer added, so it is
/// logged rather than returned (#3718).
#[allow(clippy::result_large_err)]
fn apkindex_build_error(what: &str, e: std::io::Error) -> Response {
    tracing::error!(error = %e, what, "Failed to build APKINDEX member");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("Failed to build {what}"),
    )
        .into_response()
}

// ---------------------------------------------------------------------------
// GET /alpine/{repo_key}/{branch}/{repository}/{arch}/APKINDEX.tar.gz
// ---------------------------------------------------------------------------

/// Turn the outcome of signing the APKINDEX into either the signature to embed
/// or an error response.
///
/// The three outcomes are distinct and must stay distinct:
/// * `Ok(None)` — the repository has no active signing key, so serving the index
///   unsigned is the intended, configured behaviour.
/// * `Ok(Some(_))` — a signature was produced; embed it.
/// * `Err(_)` — signing was configured but failed. This must surface as a hard
///   500, never be collapsed into "serve unsigned": apk clients that require
///   signatures would otherwise be handed an unsigned index under a 200 (#2660).
#[allow(clippy::result_large_err)]
fn resolve_apkindex_signature(
    result: crate::error::Result<Option<Vec<u8>>>,
) -> Result<Option<Vec<u8>>, Response> {
    result.map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            crate::api::handlers::internal_err_message("Failed to sign APKINDEX", &e),
        )
            .into_response()
    })
}

async fn apk_index(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, branch, repository, arch)): Path<(String, String, String, String)>,
) -> Result<Response, Response> {
    let repo = resolve_alpine_repo(&state.db, &repo_key).await?;

    // For remote repos, proxy the APKINDEX.tar.gz from upstream as-is so that
    // the upstream cryptographic signatures are preserved. Generating a local
    // index would break apk's signature verification.
    if repo.repo_type == RepositoryType::Remote {
        if let (Some(ref upstream_url), Some(ref proxy)) =
            (&repo.upstream_url, &state.proxy_service)
        {
            let upstream_path = build_apk_index_upstream_path(&branch, &repository, &arch);
            let (content, content_type) = proxy_helpers::proxy_fetch_capped(
                proxy,
                repo.id,
                &repo_key,
                upstream_url,
                &upstream_path,
                proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
            )
            .await?;

            return Ok(passthrough_apkindex_response(content, content_type));
        }
    }

    if repo.repo_type == RepositoryType::Virtual {
        return virtual_apk_index(&state, auth.as_ref(), &repo, &branch, &repository, &arch).await;
    }

    // Hosted repos: generate APKINDEX from local artifacts.
    let mut artifacts =
        list_alpine_artifacts(&state.db, repo.id, &branch, &repository, &arch).await?;

    backfill_apk_metadata(&state, &repo.storage_location(), &mut artifacts).await;

    let apkindex_text = generate_apkindex_text(&artifacts, &arch);
    signed_apkindex_response(&state, repo.id, &apkindex_text).await
}

/// Serve `apkindex_text` as an `APKINDEX.tar.gz`, signed with `sign_repo_id`'s
/// key when that repository has one.
async fn signed_apkindex_response(
    state: &SharedState,
    sign_repo_id: uuid::Uuid,
    apkindex_text: &str,
) -> Result<Response, Response> {
    // Build the index segment first: apk's signature covers these exact
    // compressed bytes, so they are signed and then served unchanged (#3021).
    let mtime = tar_mtime_now();
    let index_segment = build_apkindex_segment(apkindex_text, mtime)
        .map_err(|e| apkindex_build_error("the APKINDEX archive", e))?;

    // Sign the index segment if signing is configured for this repository.
    let signing_svc = SigningService::new(state.db.clone(), &state.config.jwt_secret);
    let signature = resolve_apkindex_signature(
        signing_svc
            .sign_apk_index(sign_repo_id, &index_segment)
            .await,
    )?;

    let signature_segment = signature
        .map(|sig| build_apk_signature_segment(&sig, mtime))
        .transpose()
        .map_err(|e| apkindex_build_error("the APKINDEX signature segment", e))?;

    let tar_gz = assemble_apkindex(index_segment, signature_segment);

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/gzip")
        .header(CONTENT_LENGTH, tar_gz.len().to_string())
        .body(Body::from(tar_gz))
        .unwrap())
}

/// Serve a proxied upstream `APKINDEX.tar.gz` byte for byte, so the upstream
/// signature still verifies.
fn passthrough_apkindex_response(content: Bytes, content_type: Option<String>) -> Response {
    Response::builder()
        .status(StatusCode::OK)
        .header(
            CONTENT_TYPE,
            content_type.unwrap_or_else(|| "application/gzip".to_string()),
        )
        .header(CONTENT_LENGTH, content.len().to_string())
        .body(Body::from(content))
        .unwrap()
}

/// Whether a Virtual member stores its own packages (and so contributes them to
/// the merged index from the database rather than from an upstream).
fn is_hosted_member(repo_type: &RepositoryType) -> bool {
    matches!(repo_type, RepositoryType::Local | RepositoryType::Staging)
}

/// The APKINDEX of a Virtual repository (#5622).
///
/// Walks only the members the caller may read (#3323). With no hosted member
/// the first Remote member whose upstream answers is passed through unchanged,
/// so the upstream signature keeps verifying. With a hosted (Local/Staging)
/// member the index is a merge, in member priority order, of every hosted
/// member's packages and every answering Remote member's upstream entries,
/// signed with the virtual repository's key.
///
/// A member that could not answer (an upstream 5xx, a transport failure; see
/// [`proxy_helpers::is_member_unavailable_response`]) never turns into an empty
/// `200`: when no member contributed and one was unavailable the answer is the
/// retryable `503` of [`proxy_helpers::member_unavailable_response`] (#5504),
/// since apk would otherwise cache an index that lists nothing. An empty index
/// is served only when every member answered definitively.
async fn virtual_apk_index(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    branch: &str,
    repository: &str,
    arch: &str,
) -> Result<Response, Response> {
    let upstream_path = build_apk_index_upstream_path(branch, repository, arch);
    let members = proxy_helpers::authorized_virtual_members(&state.db, auth, repo.id).await?;
    let merge = members.iter().any(|m| is_hosted_member(&m.repo_type));

    let mut index = MergedApkIndex::default();
    let mut member_unavailable = false;
    for member in &members {
        if is_hosted_member(&member.repo_type) {
            let mut artifacts =
                list_alpine_artifacts(&state.db, member.id, branch, repository, arch).await?;
            backfill_apk_metadata(state, &member.storage_location(), &mut artifacts).await;
            index.extend(&generate_apkindex_text(&artifacts, arch));
            continue;
        }
        if member.repo_type != RepositoryType::Remote {
            continue;
        }
        let (Some(upstream_url), Some(proxy)) = (&member.upstream_url, &state.proxy_service) else {
            continue;
        };
        let fetched = proxy_helpers::proxy_fetch_capped(
            proxy,
            member.id,
            &member.key,
            upstream_url,
            &upstream_path,
            proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        )
        .await;
        match fetched {
            Ok((content, content_type)) if !merge => {
                return Ok(passthrough_apkindex_response(content, content_type));
            }
            Ok((content, _)) => match apkindex_text_from_archive(&content) {
                Some(text) => {
                    index.extend(&text);
                    index.contributed = true;
                }
                None => tracing::warn!(
                    member_key = %member.key,
                    "upstream APKINDEX of virtual member is unreadable, leaving it out of the merge"
                ),
            },
            Err(response) => {
                if proxy_helpers::is_member_unavailable_response(&response) {
                    member_unavailable = true;
                }
                tracing::debug!(
                    member_key = %member.key,
                    status = %response.status(),
                    "APKINDEX proxy fetch failed for virtual member, trying next"
                );
            }
        }
    }

    if member_unavailable && !index.contributed {
        return Err(proxy_helpers::member_unavailable_response());
    }
    signed_apkindex_response(state, repo.id, &index.text).await
}

/// Upper bound on the inflated size of an upstream `APKINDEX.tar.gz` read for a
/// Virtual merge. The largest Alpine indexes (`community`, `testing`) inflate
/// to a few tens of MB; the cap keeps a hostile upstream from exhausting memory.
const APKINDEX_MAX_INFLATED_BYTES: u64 = 128 * 1024 * 1024;

/// The `APKINDEX` text inside an `APKINDEX.tar.gz` (signed or not).
///
/// The archive is a run of gzip members (an optional cut signature tar followed
/// by the index tar), read as one tar stream exactly as apk-tools does.
fn apkindex_text_from_archive(data: &[u8]) -> Option<String> {
    let inflated = Read::take(
        flate2::read::MultiGzDecoder::new(data),
        APKINDEX_MAX_INFLATED_BYTES,
    );
    let mut archive = tar::Archive::new(inflated);
    for entry in archive.entries().ok()? {
        let mut entry = entry.ok()?;
        if entry.path().ok()?.as_os_str() == "APKINDEX" {
            let mut text = String::new();
            entry.read_to_string(&mut text).ok()?;
            return Some(text);
        }
    }
    None
}

/// The merged text of a Virtual APKINDEX: one stanza per `(P:, V:)`, the
/// highest-priority member's entry winning.
#[derive(Default)]
struct MergedApkIndex {
    text: String,
    seen: std::collections::HashSet<(String, String)>,
    /// Whether any member contributed: a hosted member with an indexable
    /// package or a Remote member whose upstream index was read.
    contributed: bool,
}

impl MergedApkIndex {
    /// Append the stanzas of `apkindex_text` not already present.
    fn extend(&mut self, apkindex_text: &str) {
        for stanza in apkindex_text.split("\n\n") {
            let stanza = stanza.trim_matches('\n');
            if stanza.is_empty() {
                continue;
            }
            let field = |key: &str| {
                stanza
                    .lines()
                    .find_map(|line| line.strip_prefix(key))
                    .map(str::to_string)
            };
            let (Some(name), Some(version)) = (field("P:"), field("V:")) else {
                continue;
            };
            if !self.seen.insert((name, version)) {
                continue;
            }
            self.text.push_str(stanza);
            self.text.push_str("\n\n");
            self.contributed = true;
        }
    }
}

/// Whether an artifact already carries the apk-native checksum in its metadata.
fn has_apk_checksum(artifact: &AlpineArtifact) -> bool {
    artifact
        .metadata
        .as_ref()
        .and_then(|m| m.get("apk_checksum"))
        .and_then(|v| v.as_str())
        .is_some_and(|c| !c.is_empty())
}

/// Whether an artifact is indexed with the current field set: it has an apk
/// checksum *and* its index fields were derived at [`APK_INDEX_FIELDS_VERSION`]
/// or later.
///
/// `>=` for the same rollback reason as the failure markers: fields a newer
/// backend derived are a superset of what this one would.
fn has_current_apk_index_fields(artifact: &AlpineArtifact) -> bool {
    has_apk_checksum(artifact)
        && artifact
            .metadata
            .as_ref()
            .and_then(|m| m.get(APK_INDEX_FIELDS_FIELD))
            .and_then(|v| v.as_i64())
            .is_some_and(|version| version >= APK_INDEX_FIELDS_VERSION)
}

/// Whether a parser at least as new as this one already failed on these bytes.
///
/// `>=` rather than `==` so a marker left by a *newer* parser is still honoured
/// after a rollback: if a better parser could not read the package, this one
/// cannot either.
fn apk_parse_already_failed(artifact: &AlpineArtifact) -> bool {
    artifact
        .metadata
        .as_ref()
        .and_then(|m| m.get(APK_PARSE_FAILED_FIELD))
        .and_then(|v| v.as_i64())
        .is_some_and(|version| version >= APK_PARSER_VERSION)
}

/// Whether a reader with a head window no larger than this one already stopped
/// short on these bytes.
///
/// `>=` rather than `==` so the marker only suppresses a re-read while the
/// window is still too small to have changed the answer: widen
/// [`APK_BACKFILL_HEAD_BYTES`] and every artifact recorded at a narrower window
/// is retried.
fn apk_head_was_truncated(artifact: &AlpineArtifact) -> bool {
    let window = i64::try_from(APK_BACKFILL_HEAD_BYTES).unwrap_or(i64::MAX);
    artifact
        .metadata
        .as_ref()
        .and_then(|m| m.get(APK_PARSE_TRUNCATED_FIELD))
        .and_then(|v| v.as_i64())
        .is_some_and(|recorded| recorded >= window)
}

/// Whether the index backfill should read this artifact's bytes.
///
/// Two populations are read: packages with no index metadata at all, and
/// packages indexed with an older field set ([`APK_INDEX_FIELDS_VERSION`]) —
/// still listed, but without the `P:`/`V:` identity, `k:` and `i:` an older
/// backend never recorded (#5254).
///
/// Every term matters. Without the field-set test a package would be re-read once
/// it is already indexed; without the marker tests an artifact this reader cannot
/// index would be fetched and re-parsed on *every* index request forever, which
/// is unmetered work for an endpoint that is anonymous on public repositories.
/// The markers apply to the stale population too: a re-read that fails records
/// its marker, which ends the re-reads while the entry keeps the fields it
/// already had. The two markers are separate because they expire on different
/// things: a parse failure is a verdict on the bytes that only a better parser
/// can overturn, a truncated read is a limit of the window that a wider one
/// lifts.
fn needs_apk_backfill(artifact: &AlpineArtifact) -> bool {
    !has_current_apk_index_fields(artifact)
        && !apk_parse_already_failed(artifact)
        && !apk_head_was_truncated(artifact)
}

/// The artifacts one index request reads, as indices into `artifacts`: at most
/// [`APK_BACKFILL_MAX_PER_REQUEST`] of those [`needs_apk_backfill`] accepts.
///
/// Packages missing from the index altogether go first; ones that are listed
/// but carry an older field set only get what is left of the budget. Within
/// each group the listing order is kept, so successive requests make steady
/// progress through the same queue.
fn select_apk_backfill(artifacts: &[AlpineArtifact]) -> Vec<usize> {
    let mut selected: Vec<usize> = artifacts
        .iter()
        .enumerate()
        .filter(|(_, a)| needs_apk_backfill(a))
        .map(|(i, _)| i)
        .collect();
    // Stable, so the listing order survives inside each group.
    selected.sort_by_key(|&i| has_apk_checksum(&artifacts[i]));
    selected.truncate(APK_BACKFILL_MAX_PER_REQUEST);
    selected
}

/// What reading a stored package told us about it.
enum ApkBackfillOutcome {
    /// The package was read and parsed; its index metadata is available.
    Parsed(Box<ApkPackageInfo>),
    /// The object was read *to its end* and is not a package this parser can
    /// index. This is a property of the bytes, so re-reading them cannot change
    /// the answer and the verdict is recorded.
    Unreadable,
    /// The head window filled before the control segment was found, so the object
    /// runs past what was read. Says nothing about the bytes that were never
    /// fetched — a valid package can carry its control segment further in than
    /// this reader looks — so it is recorded as a limit of the window rather than
    /// as a verdict, and a wider window retries it.
    Truncated,
    /// The bytes could not be read at all. This says nothing about the package,
    /// so no verdict is recorded: a storage blip must not permanently de-index a
    /// good package. The artifact is retried on the next index request.
    Unavailable,
}

/// Read the head of a stored `.apk` and parse the index metadata out of it.
///
/// Only [`APK_BACKFILL_HEAD_BYTES`] are fetched — the control segment precedes
/// the data segment — so a multi-GB package never lands in memory.
///
/// The window is asked for in full rather than clamped to `artifact.size_bytes`,
/// and every backend clamps the range to the object itself (a short read *is* the
/// end of the object). That keeps the read bounded exactly as before while
/// leaving the object's length to storage, which knows it, rather than to a
/// column that may not: `size_bytes` carries no `CHECK` constraint, and one that
/// understated its object used to truncate this read and get the resulting parse
/// failure recorded as a verdict on the package.
async fn read_apk_backfill(
    storage: &dyn StorageBackend,
    artifact: &AlpineArtifact,
) -> ApkBackfillOutcome {
    let head = match storage
        .get_range(&artifact.storage_key, 0, APK_BACKFILL_HEAD_BYTES)
        .await
    {
        Ok(head) => head,
        Err(e) => {
            tracing::warn!(
                artifact_id = %artifact.id,
                storage_key = %artifact.storage_key,
                "Alpine index backfill: cannot read package, will retry: {}",
                e
            );
            return ApkBackfillOutcome::Unavailable;
        }
    };

    // Whether the parser saw the whole object. A read that stopped short of the
    // window reached the object's end, so there are no bytes left for a wider
    // window to find; one that filled the window may have left the control
    // segment just past it. An object exactly the size of the window is treated
    // as truncated — the read cannot tell it apart from a longer one, and the
    // safe side of that ambiguity is to not record a verdict.
    let complete = head.len() < APK_BACKFILL_HEAD_BYTES;

    match parse_apk_package(&head) {
        Some(apk_info) => ApkBackfillOutcome::Parsed(Box::new(apk_info)),
        // The parser read the object end to end and found no control segment.
        // Recorded against APK_PARSER_VERSION, so a reader that learns to handle
        // these bytes — an apk v3 reader, a larger APK_MAX_SEGMENT_INFLATED_BYTES
        // for a control segment this one refused to inflate — retries them.
        None if complete => {
            tracing::warn!(
                artifact_id = %artifact.id,
                path = %artifact.path,
                parser_version = APK_PARSER_VERSION,
                "Alpine index backfill: no apk control segment; package will not be indexed"
            );
            ApkBackfillOutcome::Unreadable
        }
        None => {
            tracing::warn!(
                artifact_id = %artifact.id,
                path = %artifact.path,
                head_bytes = APK_BACKFILL_HEAD_BYTES,
                "Alpine index backfill: no apk control segment within the head window; \
                 package will not be indexed until the window is widened"
            );
            ApkBackfillOutcome::Truncated
        }
    }
}

/// Derive the missing index metadata for packages stored before it was recorded
/// at upload time, so they are not silently dropped from the index.
///
/// Every artifact this touches ends up with a persisted result — its index
/// metadata, or a [`APK_PARSE_FAILED_FIELD`] / [`APK_PARSE_TRUNCATED_FIELD`]
/// marker — so a package's bytes are read at most once per parser version and
/// head window rather than on every index request. The
/// work is capped per request ([`APK_BACKFILL_MAX_PER_REQUEST`]) and persisted as
/// it goes, so a large repository converges over successive requests and a
/// cancelled request keeps the progress it made.
async fn backfill_apk_metadata(
    state: &SharedState,
    location: &crate::storage::StorageLocation,
    artifacts: &mut [AlpineArtifact],
) {
    let selected = select_apk_backfill(artifacts);
    if selected.is_empty() {
        return;
    }

    let storage = match state.storage_for_repo(location) {
        Ok(storage) => storage,
        Err(e) => {
            tracing::warn!("Alpine index backfill: storage unavailable: {}", e);
            return;
        }
    };

    for index in selected {
        let artifact = &mut artifacts[index];
        let mut identity = None;
        let fields = match read_apk_backfill(storage.as_ref(), artifact).await {
            ApkBackfillOutcome::Parsed(apk_info) => {
                identity = apk_package_identity(&apk_info.pkginfo)
                    .map(|(name, version)| (name.to_string(), version.to_string()));
                apk_info_metadata_fields(&apk_info)
            }
            ApkBackfillOutcome::Unreadable => {
                // Record the failure so these bytes are not fetched and re-parsed
                // on every subsequent index request. Keyed by parser version, so a
                // parser that learns to read them retries automatically.
                let mut fields = serde_json::Map::new();
                fields.insert(APK_PARSE_FAILED_FIELD.into(), APK_PARSER_VERSION.into());
                fields
            }
            ApkBackfillOutcome::Truncated => {
                // Bound the re-reads without condemning the package: keyed by the
                // window that was too small, so widening it retries automatically.
                let mut fields = serde_json::Map::new();
                let window = i64::try_from(APK_BACKFILL_HEAD_BYTES).unwrap_or(i64::MAX);
                fields.insert(APK_PARSE_TRUNCATED_FIELD.into(), window.into());
                fields
            }
            ApkBackfillOutcome::Unavailable => continue,
        };

        let patch = serde_json::Value::Object(fields.clone());
        let stored = persist_apk_backfill(&state.db, artifact.id, &patch, identity.as_ref()).await;

        if let Err(e) = stored {
            tracing::warn!(
                artifact_id = %artifact.id,
                "Alpine index backfill: cannot persist metadata for {}: {}",
                artifact.path,
                e
            );
            // Not persisted: leave the in-memory metadata alone so this request
            // does not index an entry the next request would have to redo.
            continue;
        }

        let mut metadata = artifact
            .metadata
            .clone()
            .unwrap_or_else(|| serde_json::json!({}));
        if let Some(map) = metadata.as_object_mut() {
            map.extend(fields);
            artifact.metadata = Some(metadata);
        }
        if let Some((name, version)) = identity {
            artifact.name = name;
            artifact.version = Some(version);
        }
    }
}

/// Persist one backfill result: merge `patch` into the artifact's metadata and,
/// when the package's own `.PKGINFO` identity was read, correct the
/// `artifacts.name`/`version` columns to it — in one transaction, so a row is
/// never left marked current with its columns still wrong.
///
/// The columns are corrected because the index is not their only reader:
/// listings, search (the `search_vector` trigger follows `name`) and the
/// package catalog backfill all take the package identity from them. An upload through the generic endpoint fills them positionally
/// from the path (`v3.24` / `main`, #5254), and nothing else ever revisits them.
/// The `WHERE` leaves an already-correct row untouched.
///
/// The metadata is merged server-side (`||`) rather than written back from a
/// snapshot read before the package fetch: concurrent index requests and uploads
/// touch the same row, and a plain `SET metadata = $2` would drop whatever they
/// wrote in the meantime.
async fn persist_apk_backfill(
    db: &PgPool,
    artifact_id: uuid::Uuid,
    patch: &serde_json::Value,
    identity: Option<&(String, String)>,
) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    sqlx::query!(
        r#"
        INSERT INTO artifact_metadata (artifact_id, format, metadata)
        VALUES ($1, 'alpine', $2)
        ON CONFLICT (artifact_id)
        DO UPDATE SET metadata = artifact_metadata.metadata || $2
        "#,
        artifact_id,
        patch,
    )
    .execute(&mut *tx)
    .await?;
    if let Some((name, version)) = identity {
        sqlx::query!(
            r#"
            UPDATE artifacts
            SET name = $2, version = $3, updated_at = NOW()
            WHERE id = $1
              AND (name IS DISTINCT FROM $2 OR version IS DISTINCT FROM $3)
            "#,
            artifact_id,
            name,
            version,
        )
        .execute(&mut *tx)
        .await?;
    }
    tx.commit().await
}

// ---------------------------------------------------------------------------
// GET /alpine/{repo_key}/{branch}/keys/artifact-keeper.rsa.pub - Public key
// ---------------------------------------------------------------------------

async fn public_key(
    State(state): State<SharedState>,
    Path((repo_key, _branch)): Path<(String, String)>,
) -> Result<Response, Response> {
    let repo = resolve_alpine_repo(&state.db, &repo_key).await?;

    let signing_svc = SigningService::new(state.db.clone(), &state.config.jwt_secret);
    let public_pem = signing_svc
        .get_repo_public_key(repo.id)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                crate::api::handlers::internal_err_message("Failed to retrieve public key", &e),
            )
                .into_response()
        })?
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                "No signing key configured for this repository",
            )
                .into_response()
        })?;

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/x-pem-file")
        .header(
            "Content-Disposition",
            "attachment; filename=\"artifact-keeper.rsa.pub\"",
        )
        .header(CONTENT_LENGTH, public_pem.len().to_string())
        .body(Body::from(public_pem))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /alpine/{repo_key}/{branch}/{repository}/{arch}/{filename} - Download
// ---------------------------------------------------------------------------

async fn download_package(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, branch, repository, arch, filename)): Path<(
        String,
        String,
        String,
        String,
        String,
    )>,
    headers: HeaderMap,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    // rules_apko fetches an .apk's three sections as separate ranged GETs and
    // checksums each; ignoring Range answered 200 and failed all three. A
    // stored package carries no ETag, so an `If-Range` gets the whole file.
    let range_header = proxy_helpers::effective_range(&headers, None, ctx.is_head);
    if !filename.ends_with(".apk") {
        return Err((StatusCode::BAD_REQUEST, "File must have .apk extension").into_response());
    }

    let repo = resolve_alpine_repo(&state.db, &repo_key).await?;
    // #4365 item 3: on a proxying repository the branch, repository, arch and
    // file name are the upstream path and the proxy-cache key, so an
    // ambiguous one is a 400 before anything is fetched, scanned or not.
    proxy_helpers::reject_ambiguous_client_segments(
        repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual,
        &[&branch, &repository, &arch, &filename],
    )?;

    let artifact_path = build_alpine_artifact_path(&branch, &repository, &arch, &filename);

    let artifact = sqlx::query!(
        r#"
        SELECT id, storage_key, size_bytes, checksum_sha256
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND path = $2
        LIMIT 1
        "#,
        repo.id,
        artifact_path
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    // #6433: a proxy-cache row nothing vouches for is no row (the proxy path
    // below resolves it); a held or refused one is the gate's answer.
    let artifact = proxy_helpers::vouched_row(&state, repo.id, artifact, |a| {
        proxy_helpers::ServedRowRef::new(&a.storage_key, Some(a.size_bytes))
    })
    .await?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Package not found").into_response());

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) => {
            // #4113: scan-on-proxy, Remote and Virtual. `None` when nothing
            // scans: the paths below are untouched.
            if let Some(served) = serve_scanned_apk_download(
                &state,
                auth.as_ref(),
                &repo,
                (&branch, &repository, &arch, &filename),
                &ctx,
            )
            .await?
            {
                return served;
            }
            if repo.repo_type == RepositoryType::Remote {
                if let Some(response) = try_proxy_apk(
                    &state,
                    &repo,
                    &repo_key,
                    &branch,
                    &repository,
                    &arch,
                    &filename,
                    &ctx,
                    &headers,
                )
                .await?
                {
                    return Ok(response);
                }
            }

            // Virtual repo: try each member in priority order
            if repo.repo_type == RepositoryType::Virtual {
                let db = state.db.clone();
                let upstream_path = format!("{}/{}/{}/{}", branch, repository, arch, filename);
                let artifact_path_clone = artifact_path.clone();
                let result = proxy_helpers::resolve_virtual_download(
                    &state.db,
                    auth.as_ref(),
                    state.proxy_service.as_deref(),
                    repo.id,
                    &upstream_path,
                    Some(&ctx),
                    |member_id, location| {
                        let db = db.clone();
                        let state = state.clone();
                        let path = artifact_path_clone.clone();
                        async move {
                            proxy_helpers::local_fetch_by_path(
                                &db, &state, member_id, &location, &path,
                            )
                            .await
                        }
                    },
                )
                .await?;

                return proxy_helpers::apply_range_to_streamed_serve(
                    proxy_helpers::stream_fetch_result(result, APK_CONTENT_TYPE, None)?,
                    &headers,
                    ctx.is_head,
                );
            }

            return Err(not_found);
        }
    };

    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    // Check quarantine status before serving
    crate::services::quarantine_service::check_artifact_download(&state.db, artifact.id)
        .await
        .map_err(|e| e.into_response())?;

    match storage.get_stream(&artifact.storage_key).await {
        Ok(stream) => {
            // #5076: a row a scanning Remote holds goes through the scan
            // gate, graded as the proxied `.apk` would be.
            let proxy_helpers::StoredRowBody { body: stream, scan } =
                proxy_helpers::gate_opened_stored_row(
                    &state,
                    storage.as_ref(),
                    &proxy_helpers::StoredRow {
                        repo: &repo,
                        filename: &filename,
                        artifact_id: artifact.id,
                        storage_key: &artifact.storage_key,
                        size_bytes: artifact.size_bytes,
                        is_head: ctx.is_head,
                    },
                    ApkPackage {
                        arch: &arch,
                        release:
                            crate::api::handlers::proxy_scan_archive::alpine_release_from_branch(
                                &branch,
                            ),
                    },
                    stream,
                )
                .await?;

            // Record download
            crate::services::artifact_service::record_download(&state.db, artifact.id, &ctx).await;

            serve_ranged_apk(
                range_header,
                artifact.size_bytes.max(0) as u64,
                stream,
                &filename,
                &artifact.checksum_sha256,
            )
            .map(|resp| proxy_helpers::StoredRowBody::stamp(scan, resp))
            .map(|resp| {
                proxy_helpers::revalidate_if_mutable(&repo, &artifact.checksum_sha256, resp)
            })
        }
        Err(crate::error::AppError::NotFound(_)) if repo.repo_type != RepositoryType::Remote => {
            // Hosted artifact: file absent from storage. Serialise concurrent
            // readers with local hydration coordination and retry once.
            // Returns 507 if the file is still missing after the retry window.
            let content = proxy_helpers::coordinated_retry_get(
                &state.db,
                artifact.id,
                &artifact.storage_key,
                &*storage,
            )
            .await?;
            proxy_helpers::verify_served_row(&state.db, &repo, artifact.id, &content).await?;

            crate::services::artifact_service::record_download(&state.db, artifact.id, &ctx).await;

            let total = content.len() as u64;
            serve_ranged_apk(
                range_header,
                total,
                futures::stream::once(async move { Ok(content) }).boxed(),
                &filename,
                &artifact.checksum_sha256,
            )
            .map(|resp| {
                proxy_helpers::revalidate_if_mutable(&repo, &artifact.checksum_sha256, resp)
            })
        }
        Err(e) => {
            // Storage retrieval failed. For remote repos, the DB record may
            // have been created by the proxy cache with a storage key that
            // is not accessible via the repo's own storage backend. Fall
            // through to proxy fetch to re-download from upstream.
            tracing::warn!(
                "Storage get failed for artifact {} (key: {}): {}. Falling through to proxy.",
                artifact.id,
                artifact.storage_key,
                e,
            );
            if repo.repo_type == RepositoryType::Remote {
                // #4113: the re-fetch from upstream goes through the gate too.
                if let Some(served) = serve_scanned_apk_download(
                    &state,
                    auth.as_ref(),
                    &repo,
                    (&branch, &repository, &arch, &filename),
                    &ctx,
                )
                .await?
                {
                    return served;
                }
                if let Some(response) = try_proxy_apk(
                    &state,
                    &repo,
                    &repo_key,
                    &branch,
                    &repository,
                    &arch,
                    &filename,
                    &ctx,
                    &headers,
                )
                .await?
                {
                    return Ok(response);
                }
            }
            Err(crate::api::handlers::storage_err_plain(&e))
        }
    }
}

/// Serve a stored `.apk` with a single `Range`, so all three local serve sites
/// answer 206/416 identically.
#[allow(clippy::result_large_err)]
fn serve_ranged_apk(
    range_header: Option<&str>,
    total: u64,
    body: futures::stream::BoxStream<'static, crate::error::Result<Bytes>>,
    filename: &str,
    checksum_sha256: &str,
) -> Result<Response, Response> {
    // X-Checksum-SHA256 covers the whole object, which is what a client
    // assembling ranges verifies at the end, so keep it on a 206.
    let base_headers = vec![
        (CONTENT_TYPE, APK_CONTENT_TYPE.to_string()),
        (
            axum::http::header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{}\"", filename),
        ),
        (
            axum::http::header::HeaderName::from_static("x-checksum-sha256"),
            checksum_sha256.to_string(),
        ),
    ];
    crate::api::handlers::repositories::ranged_stream_response(
        range_header,
        total,
        body,
        base_headers,
    )
    .map_err(|e| e.into_response())
}

// ---------------------------------------------------------------------------
// Scan-on-proxy (#4113)
// ---------------------------------------------------------------------------

const APK_CONTENT_TYPE: &str = "application/vnd.alpine.package";

/// The `(cache_key, scannable)` decision for an Alpine package path (#4365
/// item 1): every `.apk` on the package route is a package.
fn apk_serve_key(upstream_path: &str) -> crate::services::proxy_service::ProxyServeKey {
    crate::services::proxy_service::route_package_serve_key(upstream_path)
}

/// The Alpine half of the generic gate (#4113): an `.apk` must be the
/// `{pkgname}-{pkgver}.apk` its file name names, built for the requested
/// architecture (or `noarch`), and is graded as that package of the release
/// the requested branch names.
struct ApkPackage<'a> {
    arch: &'a str,
    release: Option<crate::services::scanner_service::OsRelease>,
}

impl crate::api::handlers::proxy_scan_archive::ArchiveKind for ApkPackage<'_> {
    const LABEL: &'static str = "alpine package";
    const CONTENT_TYPE: &'static str = APK_CONTENT_TYPE;

    fn requested(&self) -> String {
        format!("the package file name's name and version for {}", self.arch)
    }

    fn identity(
        &self,
        filename: &str,
        bytes: &Bytes,
    ) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
        apk_identity(filename, self.arch, bytes, self.release.clone())
    }
}

/// What a proxied `.apk` says about itself (#4113): its own `.PKGINFO` must
/// name exactly the requested `{pkgname}-{pkgver}.apk`, for the requested
/// architecture or `noarch`. It is then pinned as that package of `release`
/// (from the branch), with its `origin` as the source package.
fn apk_identity(
    filename: &str,
    arch: &str,
    bytes: &Bytes,
    release: Option<crate::services::scanner_service::OsRelease>,
) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
    use crate::api::handlers::proxy_scan_archive::{
        os_package_identity, read_apk_pkginfo, ArchiveIdentity,
    };
    let info = match read_apk_pkginfo(bytes) {
        Ok(info) => info,
        Err(e) => return ArchiveIdentity::Unreadable(e),
    };
    if format!("{}-{}.apk", info.pkgname, info.pkgver) != filename
        || (info.arch != arch && info.arch != "noarch")
    {
        return ArchiveIdentity::Disagrees(format!(
            ".PKGINFO declares {}-{} for {}",
            info.pkgname, info.pkgver, info.arch
        ));
    }
    os_package_identity(
        crate::services::scanner_service::ComponentEcosystem::Alpine,
        &info.pkgname,
        &info.pkgver,
        &info.arch,
        info.origin,
        release,
    )
}

/// Inline scan-and-block for one Alpine package from one Remote repository
/// (#4113).
#[allow(clippy::too_many_arguments)]
async fn serve_scanned_apk(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    (repo_id, repo_key, upstream_url): (uuid::Uuid, &str, &str),
    cache_key: &str,
    (action, severity_gate): proxy_helpers::MemberScanPolicy,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
    kind: ApkPackage<'_>,
    disposition: Option<&str>,
) -> Result<Response, Response> {
    let filename = cache_key.rsplit('/').next().unwrap_or(cache_key);
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id,
        repo_key,
        fetch_base: upstream_url,
        format: crate::models::repository::RepositoryFormat::Alpine,
        source_path: cache_key,
        cache_path: cache_key,
        filename,
        action,
        severity_gate,
        ctx: Some(ctx),
    };
    let file = crate::api::handlers::proxy_scan_archive::ScannedArchive {
        proxy,
        kind,
        disposition,
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &file).await
}

/// The scan-on-proxy arms of an Alpine package download, Remote and Virtual
/// (#4113): `Ok(None)` when nothing scans, so the caller keeps its untouched
/// streaming path.
async fn serve_scanned_apk_download(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    (branch, repository, arch, filename): (&str, &str, &str, &str),
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Option<Result<Response, Response>>, Response> {
    use crate::api::handlers::proxy_scan_archive::{LocalLookup, ScannedRoute};
    let upstream_path = build_alpine_artifact_path(branch, repository, arch, filename);
    let serve_key = apk_serve_key(&upstream_path);
    if !serve_key.scannable {
        return Ok(None);
    }
    let Some(proxy) = state.proxy_service.as_deref() else {
        return Ok(None);
    };
    let cache_key = serve_key.cache_key.as_str();
    let route = ScannedRoute {
        upstream_path: cache_key,
        lookup: LocalLookup::ExactPath(&upstream_path),
        default_content_type: APK_CONTENT_TYPE,
        virtual_disposition: None,
    };
    let release = crate::api::handlers::proxy_scan_archive::alpine_release_from_branch(branch);
    crate::api::handlers::proxy_scan_archive::serve_scanned_package_download(
        state,
        auth,
        repo,
        route,
        false,
        ctx,
        |(id, key, upstream), policy, disposition| {
            let release = release.clone();
            async move {
                serve_scanned_apk(
                    state,
                    proxy,
                    (id, &key, &upstream),
                    cache_key,
                    policy,
                    ctx,
                    ApkPackage { arch, release },
                    disposition.as_deref(),
                )
                .await
            }
        },
    )
    .await
}

/// Attempt to proxy-fetch an APK package from the upstream remote repository.
/// Returns `Ok(Some(response))` on success, `Ok(None)` if the repo has no
/// upstream or proxy configured, or `Err(response)` on proxy failure.
#[allow(clippy::too_many_arguments)]
async fn try_proxy_apk(
    state: &SharedState,
    repo: &RepoInfo,
    repo_key: &str,
    branch: &str,
    repository: &str,
    arch: &str,
    filename: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
    headers: &HeaderMap,
) -> Result<Option<Response>, Response> {
    let (upstream_url, proxy) = match (&repo.upstream_url, &state.proxy_service) {
        (Some(u), Some(p)) => (u, p),
        _ => return Ok(None),
    };
    let upstream_path = format!("{}/{}/{}/{}", branch, repository, arch, filename);
    // #895: stream large .apk bodies (a few MiB to ~100 MiB for LLVM-class
    // packages). Default Content-Type matches the buffered handler's
    // prior fallback.
    // The proxy still caches the whole object; the range applies only to what we
    // serve. Forwarding it upstream would cache a partial under the full key.
    let result = proxy_helpers::proxy_fetch_streaming_result(
        proxy,
        repo.id,
        repo_key,
        upstream_url,
        &upstream_path,
        ctx.is_head,
    )
    .await?;
    // #3649: count the proxied serve. The streaming helper answers a warm
    // cache HIT from storage and a cold MISS from upstream through the same
    // call, so recording once it resolves counts both -- the cache hit #3649
    // reported as invisible included -- while a 404/502 still counts nothing.
    // Keyed on the proxy-cache path this fetch commits under, so the count
    // lines up with the catalog row the artifact listing renders. `ctx` is
    // threaded in from `download_package` for exactly this call.
    proxy_helpers::record_proxy_download(state, repo.id, repo_key, &upstream_path, ctx).await;
    // The proxied serve is a complete `200`; the shared helper cuts the
    // client's window from it (#5554), and a cold fill the client stops
    // reading at the window's end still completes (#5509).
    let resp = proxy_helpers::stream_fetch_result(result, "application/octet-stream", None)?;
    proxy_helpers::apply_range_to_streamed_serve(resp, headers, ctx.is_head).map(Some)
}

// ---------------------------------------------------------------------------
// PUT /alpine/{repo_key}/{branch}/{repository}/{arch}/{filename} - Upload
// ---------------------------------------------------------------------------

async fn upload_package_put(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, branch, repository, arch, filename)): Path<(
        String,
        String,
        String,
        String,
        String,
    )>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Response> {
    // GHSA-vvc3-h39c-mrq5: enforce token scope before processing.
    let user_id = require_auth_basic_scope(auth, "alpine", "write:artifacts")?.user_id;
    let repo = resolve_alpine_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    if !filename.ends_with(".apk") {
        return Err((StatusCode::BAD_REQUEST, "File must have .apk extension").into_response());
    }

    store_apk(
        &state,
        &repo,
        &branch,
        &repository,
        &arch,
        &filename,
        &headers,
        body,
        user_id,
    )
    .await
}

// ---------------------------------------------------------------------------
// POST /alpine/{repo_key}/upload - Upload (alternative)
// ---------------------------------------------------------------------------

async fn upload_package_post(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    headers: HeaderMap,
    UploadBody(body): UploadBody,
) -> Result<Response, Response> {
    // GHSA-vvc3-h39c-mrq5: enforce token scope before processing.
    let user_id = require_auth_basic_scope(auth, "alpine", "write:artifacts")?.user_id;
    let repo = resolve_alpine_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    // Extract filename from headers
    let filename = headers
        .get("Content-Disposition")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.split("filename=")
                .nth(1)
                .map(|f| f.trim_matches('"').trim_matches('\'').to_string())
        })
        .or_else(|| {
            headers
                .get("X-Package-Filename")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
        })
        .unwrap_or_else(|| {
            let hash = sha256_hex(&body);
            format!("{}.apk", &hash[..16])
        });

    if !filename.ends_with(".apk") {
        return Err((StatusCode::BAD_REQUEST, "File must have .apk extension").into_response());
    }

    // Extract branch/repository/arch from headers or use defaults
    let branch = headers
        .get("X-Alpine-Branch")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("edge")
        .to_string();

    let repository = headers
        .get("X-Alpine-Repository")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("main")
        .to_string();

    let arch = headers
        .get("X-Alpine-Arch")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("x86_64")
        .to_string();

    store_apk(
        &state,
        &repo,
        &branch,
        &repository,
        &arch,
        &filename,
        &headers,
        body,
        user_id,
    )
    .await
}

// ---------------------------------------------------------------------------
// Shared upload logic
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn store_apk(
    state: &SharedState,
    repo: &RepoInfo,
    branch: &str,
    repository: &str,
    arch: &str,
    filename: &str,
    headers: &HeaderMap,
    content: Bytes,
    user_id: uuid::Uuid,
) -> Result<Response, Response> {
    let computed_sha256 = sha256_hex(&content);

    // Parse APK filename for metadata
    let (filename_name, filename_version) = parse_apk_filename(filename).ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            format!(
                "Invalid APK filename '{}'. Expected format: {{name}}-{{version}}.apk",
                filename
            ),
        )
            .into_response()
    })?;

    // Read the index metadata out of the package itself. An unreadable package is
    // stored anyway (uploads are not gated on parsing), but it cannot be indexed:
    // apk-tools keys every entry on the checksum of the package's control segment.
    let apk_info = parse_apk_package(&content);
    if apk_info.is_none() {
        tracing::warn!(
            "Alpine upload {}: no apk control segment found; package will not be indexed",
            filename
        );
    }

    // The package is indexed, catalogued and stored under the identity its own
    // `.PKGINFO` declares, the one `apk index` uses (#5254); the file name is
    // only the fallback for a package whose control segment did not parse.
    let (pkg_name, pkg_version) = resolve_upload_identity(
        filename,
        (filename_name, filename_version),
        apk_info.as_ref(),
    );

    let artifact_path = build_alpine_artifact_path(branch, repository, arch, filename);

    // Check for duplicate
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT checksum_sha256 FROM artifacts \
         WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
    )
    .bind(repo.id)
    .bind(&artifact_path)
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // Identical bytes are not a replacement (#5188): they keep the live row,
    // its id and approvals, with the same 409 a write-once repository gives.
    if existing.as_deref().is_some_and(|live| {
        !repo.overwrite_allowed() || live.trim().eq_ignore_ascii_case(&computed_sha256)
    }) {
        return Err((StatusCode::CONFLICT, "Package already exists").into_response());
    }
    // #5188: a mutable repository replaces the live row. It is retired in the
    // publish transaction below, never before, so a failure on quota, storage
    // or the INSERT leaves the old package and its scan / approval state.
    let replacing = existing.is_some();

    // Refuse an over-quota upload before a soft-deleted row at this path is
    // purged (#4422).
    super::publish_quota::preflight_publish_quota(
        &state.db,
        repo.id,
        super::publish_quota::PublishAt::Path(&artifact_path),
        content.len() as i64,
    )
    .await?;

    // GHSA-2f3m-rx6c-qp6f: a trashed release comes back with its own bytes only.
    super::purge_tombstone_for_republish(
        &state.db,
        crate::models::repository::RepositoryFormat::Alpine,
        repo.id,
        &artifact_path,
        &computed_sha256,
    )
    .await?;

    // Store the file
    // A replacement never writes the key the live row still serves.
    let storage_key = match build_alpine_storage_key(repo.id, &artifact_path) {
        key if replacing => {
            crate::services::artifact_service::overwrite_storage_key(&key, &computed_sha256)
        }
        key => key,
    };
    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    storage
        .put(&storage_key, content.clone())
        .await
        .map_err(|e| crate::api::handlers::storage_err_plain(&e))?;

    let size_bytes = content.len() as i64;
    // #5188: a replacement is held in its publish transaction, never after.
    let overwrite_hold_until = if replacing {
        crate::services::quarantine_service::upload_hold_until(&state.db, repo.id).await
    } else {
        None
    };

    // Insert artifact record
    let mut tx = super::proxy_helpers::begin_guarded_publish(
        state,
        repo,
        &artifact_path,
        &storage_key,
        &content,
    )
    .await?;
    let mut retired = if replacing {
        crate::services::artifact_service::retire_overwritten_artifact(
            &mut tx,
            repo.id,
            &repo.storage_location(),
            &artifact_path,
            None,
            crate::services::artifact_service::OverwriteReplacement {
                storage_key: &storage_key,
                checksum_sha256: &computed_sha256,
                uploaded_by: Some(user_id),
            },
        )
        .await
        .map_err(|e| e.into_response())?
    } else {
        None
    };
    let artifact_id = sqlx::query_scalar!(
        r#"
        INSERT INTO artifacts (
            repository_id, path, name, version, size_bytes,
            checksum_sha256, content_type, storage_key, uploaded_by
        )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING id
        "#,
        repo.id,
        artifact_path,
        pkg_name,
        pkg_version,
        size_bytes,
        computed_sha256,
        "application/vnd.alpine.package",
        storage_key,
        user_id,
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(crate::api::handlers::db_err)?;
    crate::services::artifact_service::settle_overwrite(
        &mut tx,
        retired.as_mut_slice(),
        artifact_id,
        overwrite_hold_until,
    )
    .await
    .map_err(|e| e.into_response())?;
    crate::services::quarantine_service::apply_upload_hold_hosted(&mut tx, repo.id, artifact_id)
        .await
        .map_err(axum::response::IntoResponse::into_response)?;
    tx.commit().await.map_err(crate::api::handlers::db_err)?;
    crate::services::artifact_service::forget_retired_artifact(
        state.search_service.as_ref(),
        retired.as_slice(),
    );

    crate::services::scanner_service::trigger_scan_on_upload(
        &state.db,
        state.scanner_service.clone(),
        repo.id,
        artifact_id,
    )
    .await;

    // Store Alpine-specific metadata, including everything the APKINDEX needs
    // from the package itself (apk-native checksum + `.PKGINFO` fields).
    let alpine_metadata = build_alpine_artifact_metadata(
        &pkg_name,
        &pkg_version,
        arch,
        branch,
        repository,
        filename,
        apk_info.as_ref(),
    );

    let _ = sqlx::query!(
        r#"
        INSERT INTO artifact_metadata (artifact_id, format, metadata)
        VALUES ($1, 'alpine', $2)
        ON CONFLICT (artifact_id) DO UPDATE SET metadata = $2
        "#,
        artifact_id,
        alpine_metadata,
    )
    .execute(&state.db)
    .await;

    // Surface the package on the Packages page (#3659). Keyed on the APK's
    // own `pkgname`/`pkgver`, never the filename; the `.PKGINFO` description
    // rides along when the control segment parsed. Fire-and-forget.
    crate::services::package_service::register_published_package(
        &state.db,
        &state.event_bus,
        crate::services::package_service::PublishedArtifact::new(artifact_id, user_id),
        repo.id,
        "alpine",
        &pkg_name,
        &pkg_version,
        size_bytes,
        &computed_sha256,
        apk_info
            .as_ref()
            .and_then(|i| i.pkginfo.description.as_deref())
            .filter(|d| !d.is_empty()),
    )
    .await;

    // Update repository timestamp
    let _ = sqlx::query!(
        "UPDATE repositories SET updated_at = NOW() WHERE id = $1",
        repo.id,
    )
    .execute(&state.db)
    .await;

    // #4725: fan out to subscribed push peers.
    super::queue_push_sync_tasks_for_upload(
        &state.db,
        headers,
        repo.id,
        artifact_id,
        &artifact_path,
        size_bytes,
    )
    .await;

    info!(
        "Alpine upload: {}-{} arch={} to repo {} ({}/{}/{})",
        pkg_name, pkg_version, arch, repo.id, branch, repository, arch
    );

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(
            build_alpine_upload_response(
                &pkg_name,
                &pkg_version,
                arch,
                branch,
                repository,
                &computed_sha256,
                size_bytes,
            )
            .to_string(),
        ))
        .unwrap())
}

// ---------------------------------------------------------------------------
// Utility helpers
// ---------------------------------------------------------------------------

/// The `(name, version)` an uploaded package is stored under: what its
/// `.PKGINFO` declares when that parsed into a representable identity, else the
/// `{name}-{version}.apk` file name.
///
/// A file name that disagrees with the package is logged rather than refused:
/// the upload is kept, as before, but apk derives the download file name from
/// the index's `P:`/`V:`, so such a package only installs once it is stored
/// under its real `{pkgname}-{pkgver}.apk`.
fn resolve_upload_identity(
    filename: &str,
    from_filename: (String, String),
    apk_info: Option<&ApkPackageInfo>,
) -> (String, String) {
    let Some((name, version)) = apk_info.and_then(|i| apk_package_identity(&i.pkginfo)) else {
        return from_filename;
    };
    if (name, version) != (from_filename.0.as_str(), from_filename.1.as_str()) {
        tracing::warn!(
            filename,
            pkgname = name,
            pkgver = version,
            "Alpine upload: file name disagrees with the package's .PKGINFO; \
             indexing it under the .PKGINFO identity"
        );
    }
    (name.to_string(), version.to_string())
}

/// Build the `artifact_metadata` JSON for an uploaded Alpine package.
///
/// `apk_info` carries the values read from the package itself; when it is absent
/// the entry keeps its filename-derived fields but has no `apk_checksum`, which
/// leaves it out of the generated APKINDEX.
fn build_alpine_artifact_metadata(
    pkg_name: &str,
    pkg_version: &str,
    arch: &str,
    branch: &str,
    repository: &str,
    filename: &str,
    apk_info: Option<&ApkPackageInfo>,
) -> serde_json::Value {
    let mut metadata = serde_json::json!({
        "name": pkg_name,
        "version": pkg_version,
        "arch": arch,
        "branch": branch,
        "repository": repository,
        "filename": filename,
    });

    if let (Some(apk_info), Some(map)) = (apk_info, metadata.as_object_mut()) {
        map.extend(apk_info_metadata_fields(apk_info));
    }

    metadata
}

/// The `artifact_metadata` fields derived from the `.apk` file itself.
///
/// Always stamped with [`APK_INDEX_FIELDS_VERSION`], so the backfill can tell a
/// row carrying this field set from one indexed before it and re-read only the
/// latter.
fn apk_info_metadata_fields(
    apk_info: &ApkPackageInfo,
) -> serde_json::Map<String, serde_json::Value> {
    let mut fields = serde_json::Map::new();
    let info = &apk_info.pkginfo;

    fields.insert("apk_checksum".into(), apk_info.checksum.clone().into());
    fields.insert(
        APK_INDEX_FIELDS_FIELD.into(),
        APK_INDEX_FIELDS_VERSION.into(),
    );
    if let Some(installed_size) = info.installed_size {
        fields.insert("installed_size".into(), installed_size.into());
    }
    if let Some(build_time) = info.build_time {
        fields.insert("build_time".into(), build_time.into());
    }
    if let Some(priority) = info.provider_priority {
        fields.insert("provider_priority".into(), priority.into());
    }
    for (field, value) in [
        // The package's own identity, kept apart from the upload-time
        // `name`/`version` so the index can tell what the package says about
        // itself from what its path or file name said (#5254).
        ("pkgname", &info.name),
        ("pkgver", &info.version),
        ("description", &info.description),
        ("url", &info.url),
        ("license", &info.license),
        ("origin", &info.origin),
        ("maintainer", &info.maintainer),
        ("commit", &info.commit),
    ] {
        if let Some(value) = value {
            fields.insert(field.into(), value.clone().into());
        }
    }
    // APKINDEX carries these as single space-separated fields.
    for (field, values) in [
        ("depends", &info.depends),
        ("provides", &info.provides),
        ("install_if", &info.install_if),
    ] {
        if !values.is_empty() {
            fields.insert(field.into(), values.join(" ").into());
        }
    }

    fields
}

/// Build the upstream path for an APKINDEX request.
///
/// Alpine mirrors structure their content as:
///   `{branch}/{repository}/{arch}/APKINDEX.tar.gz`
///
/// For example, `v3.22/main/x86_64/APKINDEX.tar.gz`.
fn build_apk_index_upstream_path(branch: &str, repository: &str, arch: &str) -> String {
    format!("{}/{}/{}/APKINDEX.tar.gz", branch, repository, arch)
}

/// Build the artifact path for an Alpine package.
///
/// Unit tests pin this (and the builders below) against hardcoded literals so a
/// format change here fails the tests (#2657).
fn build_alpine_artifact_path(
    branch: &str,
    repository: &str,
    arch: &str,
    filename: &str,
) -> String {
    format!("{}/{}/{}/{}", branch, repository, arch, filename)
}

/// Build the storage key for an Alpine package.
fn build_alpine_storage_key(repo_id: uuid::Uuid, artifact_path: &str) -> String {
    format!("alpine/{}/{}", repo_id, artifact_path)
}

/// Build the JSON upload response for an Alpine package.
#[allow(clippy::too_many_arguments)]
fn build_alpine_upload_response(
    pkg_name: &str,
    pkg_version: &str,
    arch: &str,
    branch: &str,
    repository: &str,
    sha256: &str,
    size: i64,
) -> serde_json::Value {
    serde_json::json!({
        "name": pkg_name,
        "version": pkg_version,
        "arch": arch,
        "branch": branch,
        "repository": repository,
        "sha256": sha256,
        "size": size,
    })
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    format!("{:x}", hasher.finalize())
}

// ---------------------------------------------------------------------------
// Generic-upload finalize (#5254)
// ---------------------------------------------------------------------------

/// How much of an `.apk` the generic upload paths read to record its index
/// metadata. The same window the index backfill reads: the control segment
/// precedes the data segment, so the package's data is never read.
pub(crate) const FINALIZE_HEAD_BYTES: usize = APK_BACKFILL_HEAD_BYTES;

/// The `(name, version)` the native upload route writes for an `.apk` at
/// `artifact_path`, the `{branch}/{repository}/{arch}/{name}-{version}.apk`
/// layout `PUT /alpine/{repo}/...` stores a package under and `APKINDEX` is
/// generated from. `None` for any other path (an index, a key, a file name the
/// native route refuses).
pub(crate) fn package_coordinates_from_path(artifact_path: &str) -> Option<(String, String)> {
    let segments: Vec<&str> = artifact_path.split('/').collect();
    let [branch, repository, arch, filename] = segments.as_slice() else {
        return None;
    };
    if branch.is_empty() || repository.is_empty() || arch.is_empty() {
        return None;
    }
    parse_apk_filename(filename)
}

/// What the native upload records for the package at `artifact_path`, built
/// from the package's leading bytes (`head`, at most [`FINALIZE_HEAD_BYTES`]):
/// the `(name, version)` the row and catalog are stored under, the
/// `artifact_metadata` document (`format = 'alpine'`) and the `.PKGINFO`
/// description for the catalog.
///
/// The identity is the package's own `.PKGINFO` `pkgname`/`pkgver`, as
/// [`store_apk`] resolves it, with the file name's `name`/`version` as the
/// fallback for a head without a readable control segment, which is stored
/// unindexed as the native route stores it.
pub(crate) fn finalize_document(
    artifact_path: &str,
    name: &str,
    version: &str,
    head: &[u8],
) -> ((String, String), serde_json::Value, Option<String>) {
    let mut segments = artifact_path.split('/');
    let (branch, repository, arch) = (
        segments.next().unwrap_or_default(),
        segments.next().unwrap_or_default(),
        segments.next().unwrap_or_default(),
    );
    let filename = artifact_path.rsplit('/').next().unwrap_or(artifact_path);
    let apk_info = parse_apk_package(head);
    if apk_info.is_none() {
        tracing::warn!(
            "Alpine upload {}: no apk control segment found; package will not be indexed",
            artifact_path
        );
    }
    let identity = resolve_upload_identity(
        filename,
        (name.to_string(), version.to_string()),
        apk_info.as_ref(),
    );
    let document = build_alpine_artifact_metadata(
        &identity.0,
        &identity.1,
        arch,
        branch,
        repository,
        filename,
        apk_info.as_ref(),
    );
    let description = apk_info
        .and_then(|info| info.pkginfo.description)
        .filter(|d| !d.is_empty());
    (identity, document, description)
}

// ---------------------------------------------------------------------------
// Test fixtures
// ---------------------------------------------------------------------------

/// A real `.apk` built by `abuild -F` (apk-tools 2.14.6, aarch64).
#[cfg(test)]
const MARKER_APK: &[u8] = include_bytes!("../../../tests/fixtures/dtf-marker-1.0-r0.apk");

/// The `C:` value real `apk index` emits for [`MARKER_APK`]. Captured by running
/// `apk index -o APKINDEX.tar.gz dtf-marker-1.0-r0.apk` on the same bytes, so the
/// tests pin our checksum to apk-tools rather than to our own implementation.
#[cfg(test)]
const MARKER_APK_APK_TOOLS_CHECKSUM: &str = "Q11jnfYL890CWXj/b2WxBdoVucrs4=";

/// `I:` real `apk index` emits for [`MARKER_APK`] (`.PKGINFO` `size = 22`).
#[cfg(test)]
const MARKER_APK_INSTALLED_SIZE: i64 = 22;

/// A real Alpine package carrying both `provider_priority` and `install_if`:
/// `nginx-openrc-1.30.6-r0.apk`, byte for byte as served by dl-cdn for
/// `v3.24/main/x86_64` (#5254).
#[cfg(test)]
const OPENRC_APK: &[u8] = include_bytes!("../../../tests/fixtures/nginx-openrc-1.30.6-r0.apk");

/// The stanza Alpine's own `v3.24/main/x86_64` APKINDEX carries for
/// [`OPENRC_APK`], copied verbatim from the upstream index. Generating the same
/// text from the package bytes pins every field — `k:` and `i:` included — and
/// their order to `apk index` itself.
#[cfg(test)]
const OPENRC_APK_UPSTREAM_STANZA: &str = "\
C:Q1QrCyqojt0au6v6PHGtFNlfrw+pA=
P:nginx-openrc
V:1.30.6-r0
A:x86_64
S:2488
I:1756
T:HTTP and reverse proxy server (stable version) (OpenRC init scripts)
U:https://www.nginx.org/
L:BSD-2-Clause
o:nginx
m:Jakub Jirutka <jakub@jirutka.cz>
t:1792666732
c:afc9f8046186db82c3c1b41cc1b4f1125e150f39
k:100
i:openrc nginx=1.30.6-r0

";

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;

    fn marker_apk_info() -> ApkPackageInfo {
        parse_apk_package(MARKER_APK).expect("marker .apk should parse")
    }

    /// The stored-bytes serve path must answer the same 206 the proxy path
    /// does. An apk client that fetches an archive as three ranged spans hits
    /// this arm for every span after the first, so a 200 here fails its
    /// per-span checksum exactly as a cold 200 does.
    #[test]
    fn a_stored_apk_honours_range_and_keeps_the_whole_object_checksum() {
        use futures::StreamExt as _;
        let body =
            || futures::stream::once(async { Ok(Bytes::from_static(b"0123456789")) }).boxed();

        let partial = serve_ranged_apk(Some("bytes=2-5"), 10, body(), "pkg-1.0-r0.apk", "deadbeef")
            .expect("ranged serve");
        assert_eq!(partial.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            partial
                .headers()
                .get(axum::http::header::CONTENT_RANGE)
                .unwrap(),
            "bytes 2-5/10"
        );
        assert_eq!(
            partial
                .headers()
                .get(axum::http::header::CONTENT_LENGTH)
                .unwrap(),
            "4"
        );
        // The digest covers the whole object, which is what a client
        // reassembling spans verifies at the end, so a 206 keeps it.
        assert_eq!(
            partial.headers().get("x-checksum-sha256").unwrap(),
            "deadbeef"
        );

        let full =
            serve_ranged_apk(None, 10, body(), "pkg-1.0-r0.apk", "deadbeef").expect("full serve");
        assert_eq!(full.status(), StatusCode::OK);
        assert_eq!(
            full.headers()
                .get(axum::http::header::ACCEPT_RANGES)
                .unwrap(),
            "bytes",
            "a client that probes before ranging must see the capability"
        );

        let unsatisfiable = serve_ranged_apk(
            Some("bytes=50-60"),
            10,
            body(),
            "pkg-1.0-r0.apk",
            "deadbeef",
        )
        .expect("unsatisfiable serve");
        assert_eq!(unsatisfiable.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            unsatisfiable
                .headers()
                .get(axum::http::header::CONTENT_RANGE)
                .unwrap(),
            "bytes */10"
        );
    }

    // -----------------------------------------------------------------------
    // APKINDEX signing must fail closed (#2660)
    //
    // When signing is configured but the signing operation fails, the index
    // request must become a hard 500 — it must never fall back to serving an
    // unsigned index under a 200, which would silently defeat apk clients that
    // require signatures.
    // -----------------------------------------------------------------------

    /// A signing failure must surface as a 500 error response, not be swallowed
    /// into `Ok(None)` (which would serve an unsigned index with a 200).
    #[test]
    fn signing_failure_is_not_swallowed_into_an_unsigned_index() {
        let failure: crate::error::Result<Option<Vec<u8>>> = Err(crate::error::AppError::Internal(
            "signing key unavailable".into(),
        ));

        let resolved = resolve_apkindex_signature(failure);

        let resp = resolved.expect_err(
            "a signing failure must surface as an error response, not an unsigned index",
        );
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// A repository with no active signing key legitimately serves an unsigned
    /// index: `Ok(None)` passes through without error.
    #[test]
    fn absent_signing_key_serves_unsigned_index() {
        let unconfigured: crate::error::Result<Option<Vec<u8>>> = Ok(None);

        let signature = resolve_apkindex_signature(unconfigured)
            .expect("an unconfigured signing key must not produce an error");
        assert!(signature.is_none());
    }

    /// A produced signature passes straight through to be embedded.
    #[test]
    fn produced_signature_passes_through() {
        let signed: crate::error::Result<Option<Vec<u8>>> = Ok(Some(vec![1, 2, 3, 4]));

        let signature = resolve_apkindex_signature(signed)
            .expect("a successful signature must not produce an error");
        assert_eq!(signature, Some(vec![1, 2, 3, 4]));
    }

    // -----------------------------------------------------------------------
    // Backfill read accounting
    //
    // The index backfill reads artifact bytes on an endpoint that is anonymous
    // on public repositories, so *how often* and *how much* it reads is part of
    // the contract, not an implementation detail. This backend records both.
    // -----------------------------------------------------------------------

    struct RecordingBackend {
        content: Bytes,
        /// `(offset, length)` of every ranged read.
        ranges: std::sync::Mutex<Vec<(u64, usize)>>,
        /// Whole-object reads. The backfill must never make one: `get` pulls the
        /// entire object into memory regardless of how large it is.
        full_reads: std::sync::atomic::AtomicUsize,
        /// Simulate the backend being unable to serve the object.
        fail: bool,
    }

    impl RecordingBackend {
        fn new(content: &[u8]) -> Self {
            Self {
                content: Bytes::copy_from_slice(content),
                ranges: std::sync::Mutex::new(Vec::new()),
                full_reads: std::sync::atomic::AtomicUsize::new(0),
                fail: false,
            }
        }

        fn failing() -> Self {
            Self {
                fail: true,
                ..Self::new(MARKER_APK)
            }
        }

        fn reads(&self) -> Vec<(u64, usize)> {
            self.ranges.lock().unwrap().clone()
        }

        fn full_reads(&self) -> usize {
            self.full_reads.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl StorageBackend for RecordingBackend {
        async fn put(&self, _key: &str, _content: Bytes) -> crate::error::Result<()> {
            Ok(())
        }

        async fn get(&self, _key: &str) -> crate::error::Result<Bytes> {
            self.full_reads
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.fail {
                return Err(crate::error::AppError::Storage("backend down".into()));
            }
            Ok(self.content.clone())
        }

        async fn get_range(
            &self,
            _key: &str,
            offset: u64,
            length: usize,
        ) -> crate::error::Result<Bytes> {
            self.ranges.lock().unwrap().push((offset, length));
            if self.fail {
                return Err(crate::error::AppError::Storage("backend down".into()));
            }
            let start = (offset as usize).min(self.content.len());
            let end = start.saturating_add(length).min(self.content.len());
            Ok(self.content.slice(start..end))
        }

        async fn exists(&self, _key: &str) -> crate::error::Result<bool> {
            Ok(true)
        }

        async fn delete(&self, _key: &str) -> crate::error::Result<()> {
            Ok(())
        }

        async fn put_stream(
            &self,
            key: &str,
            stream: futures::stream::BoxStream<'static, crate::error::Result<Bytes>>,
        ) -> crate::error::Result<crate::storage::PutStreamResult> {
            crate::storage::buffered_put_stream_fallback(self, key, stream).await
        }
    }

    /// An artifact whose stored bytes are `content` and which carries no index
    /// metadata yet — the state the backfill exists to resolve.
    fn unindexed_artifact(content: &[u8]) -> AlpineArtifact {
        let mut artifact = alpine_artifact(serde_json::json!({}));
        artifact.size_bytes = content.len() as i64;
        artifact
    }

    /// The backfill reads only the head of a package, never the whole object.
    /// `.apk` puts the control segment before the (arbitrarily large) data
    /// segment, and `MAX_UPLOAD_SIZE` lets a package be gigabytes.
    #[tokio::test]
    async fn test_backfill_reads_only_the_head_of_a_package() {
        let backend = RecordingBackend::new(MARKER_APK);
        let artifact = unindexed_artifact(MARKER_APK);

        let outcome = read_apk_backfill(&backend, &artifact).await;

        assert!(matches!(outcome, ApkBackfillOutcome::Parsed(_)));
        assert_eq!(backend.full_reads(), 0, "backfill read the whole object");
        // The window is requested in full and the backend clamps it to the
        // object; a package smaller than the window still costs one ranged read.
        assert_eq!(backend.reads(), vec![(0, APK_BACKFILL_HEAD_BYTES)]);
    }

    /// The read is bounded by the window and nothing else — a package may be
    /// gigabytes, and an index request must not pull one into memory.
    #[tokio::test]
    async fn test_backfill_head_read_is_capped_at_the_window() {
        let big = 8 * 1024 * 1024;
        let mut artifact = unindexed_artifact(MARKER_APK);
        artifact.size_bytes = big as i64;
        let backend = RecordingBackend::new(MARKER_APK);

        let _ = read_apk_backfill(&backend, &artifact).await;

        // A package larger than the window is read up to the window, not beyond.
        assert_eq!(backend.reads(), vec![(0, APK_BACKFILL_HEAD_BYTES)]);
        assert!(APK_BACKFILL_HEAD_BYTES < big);
    }

    /// Bytes that are not a readable package are a deterministic failure: the
    /// verdict is about the bytes, so re-reading them cannot change it.
    #[tokio::test]
    async fn test_backfill_reports_unparsable_bytes_as_unreadable() {
        let junk = vec![0u8; 4096];
        let backend = RecordingBackend::new(&junk);
        let artifact = unindexed_artifact(&junk);

        let outcome = read_apk_backfill(&backend, &artifact).await;

        assert!(matches!(outcome, ApkBackfillOutcome::Unreadable));
    }

    /// A verdict on an artifact's bytes has to come from its bytes. `size_bytes`
    /// is a column — `004_artifacts.sql` declares it `BIGINT NOT NULL` with no
    /// `CHECK`, unlike `115_oci_upload_session_parts.sql` — so a row that
    /// understates its object must not make a readable package permanently
    /// unindexable. Upload parses the full bytes and would have indexed this
    /// package; the backfill has to agree.
    #[tokio::test]
    async fn test_backfill_does_not_judge_a_package_on_an_understated_size() {
        let backend = RecordingBackend::new(MARKER_APK);
        let mut artifact = unindexed_artifact(MARKER_APK);
        artifact.size_bytes = 0;

        let outcome = read_apk_backfill(&backend, &artifact).await;

        assert!(
            matches!(outcome, ApkBackfillOutcome::Parsed(_)),
            "a readable package was judged on a size column instead of its bytes"
        );
    }

    /// A package whose control segment sits past the head window is one this
    /// reader cannot read to the end of — a limit of the reader, not a property
    /// of the bytes. Recording it as unreadable would condemn a valid package on
    /// evidence the parser never saw.
    #[tokio::test]
    async fn test_backfill_does_not_condemn_a_package_it_never_read_to_the_end() {
        let mut content = vec![0u8; APK_BACKFILL_HEAD_BYTES];
        content.extend_from_slice(MARKER_APK);
        let backend = RecordingBackend::new(&content);
        let artifact = unindexed_artifact(&content);

        let outcome = read_apk_backfill(&backend, &artifact).await;

        assert!(
            !matches!(outcome, ApkBackfillOutcome::Unreadable),
            "a package the reader never saw the end of was recorded as unreadable"
        );
        assert!(matches!(outcome, ApkBackfillOutcome::Truncated));
        // Still bounded: the object is larger than the window, and only the
        // window was read.
        assert_eq!(backend.reads(), vec![(0, APK_BACKFILL_HEAD_BYTES)]);
        assert_eq!(backend.full_reads(), 0, "backfill read the whole object");
    }

    /// A storage failure says nothing about the package, so it is reported as
    /// retryable rather than as a verdict on the bytes.
    #[tokio::test]
    async fn test_backfill_reports_storage_failure_as_unavailable_not_unreadable() {
        let backend = RecordingBackend::failing();
        let artifact = unindexed_artifact(MARKER_APK);

        let outcome = read_apk_backfill(&backend, &artifact).await;

        assert!(
            matches!(outcome, ApkBackfillOutcome::Unavailable),
            "a storage error must not be recorded as an unreadable package"
        );
    }

    // -----------------------------------------------------------------------
    // Backfill gate
    // -----------------------------------------------------------------------

    /// An artifact that is already indexed with the current field set is not
    /// read again.
    #[test]
    fn test_needs_backfill_is_false_once_indexed() {
        let artifact = alpine_artifact(serde_json::json!({
            "apk_checksum": MARKER_APK_APK_TOOLS_CHECKSUM,
            APK_INDEX_FIELDS_FIELD: APK_INDEX_FIELDS_VERSION,
        }));
        assert!(!needs_apk_backfill(&artifact));
    }

    /// Metadata written by an upload or backfill is stamped current, so a
    /// freshly parsed package is never re-read.
    #[test]
    fn test_needs_backfill_is_false_for_metadata_this_parser_writes() {
        let metadata = build_alpine_artifact_metadata(
            "dtf-marker",
            "1.0-r0",
            "aarch64",
            "v3.21",
            "main",
            "dtf-marker-1.0-r0.apk",
            Some(&marker_apk_info()),
        );
        assert!(!needs_apk_backfill(&alpine_artifact(metadata)));
    }

    /// #5254 heal: a package indexed before the identity / `k:` / `i:` fields
    /// were recorded carries a checksum but no field-set marker. It is re-read
    /// once, or it would be listed without them forever.
    #[test]
    fn test_needs_backfill_is_true_for_a_row_indexed_with_an_older_field_set() {
        let unmarked = alpine_artifact(serde_json::json!({
            "apk_checksum": MARKER_APK_APK_TOOLS_CHECKSUM,
            "installed_size": MARKER_APK_INSTALLED_SIZE,
        }));
        assert!(needs_apk_backfill(&unmarked));

        let older = alpine_artifact(serde_json::json!({
            "apk_checksum": MARKER_APK_APK_TOOLS_CHECKSUM,
            APK_INDEX_FIELDS_FIELD: APK_INDEX_FIELDS_VERSION - 1,
        }));
        assert!(needs_apk_backfill(&older));
    }

    /// A field set recorded by a newer backend is honoured after a rollback.
    #[test]
    fn test_needs_backfill_is_false_when_fields_are_from_a_newer_backend() {
        let artifact = alpine_artifact(serde_json::json!({
            "apk_checksum": MARKER_APK_APK_TOOLS_CHECKSUM,
            APK_INDEX_FIELDS_FIELD: APK_INDEX_FIELDS_VERSION + 1,
        }));
        assert!(!needs_apk_backfill(&artifact));
    }

    /// The field-set marker never stands in for the checksum itself.
    #[test]
    fn test_needs_backfill_is_true_when_marked_current_but_checksum_missing() {
        let artifact = alpine_artifact(serde_json::json!({
            APK_INDEX_FIELDS_FIELD: APK_INDEX_FIELDS_VERSION,
        }));
        assert!(needs_apk_backfill(&artifact));
    }

    /// The re-read of a stale row keeps the never-re-read-forever guarantee: once
    /// it fails (unreadable, or out of the head window) its marker ends the
    /// re-reads, and the entry keeps the fields it already had.
    #[test]
    fn test_stale_row_is_not_reread_after_a_recorded_failure() {
        for marker in [
            serde_json::json!({ APK_PARSE_FAILED_FIELD: APK_PARSER_VERSION }),
            serde_json::json!({ APK_PARSE_TRUNCATED_FIELD: APK_BACKFILL_HEAD_BYTES as i64 }),
        ] {
            let mut metadata = serde_json::json!({
                "apk_checksum": MARKER_APK_APK_TOOLS_CHECKSUM,
            });
            metadata
                .as_object_mut()
                .unwrap()
                .extend(marker.as_object().unwrap().clone());
            assert!(
                !needs_apk_backfill(&alpine_artifact(metadata.clone())),
                "a stale row whose re-read already failed would be re-read forever: {metadata}"
            );
        }
    }

    /// One index request reads at most the per-request cap, unindexed packages
    /// before stale ones, and skips everything that is current or settled.
    #[test]
    fn test_select_apk_backfill_is_capped_and_prefers_unindexed() {
        let stale = || {
            alpine_artifact(serde_json::json!({
                "apk_checksum": MARKER_APK_APK_TOOLS_CHECKSUM,
            }))
        };
        let current = || {
            alpine_artifact(serde_json::json!({
                "apk_checksum": MARKER_APK_APK_TOOLS_CHECKSUM,
                APK_INDEX_FIELDS_FIELD: APK_INDEX_FIELDS_VERSION,
            }))
        };
        let unindexed = || alpine_artifact(serde_json::json!({}));
        let failed = || {
            alpine_artifact(serde_json::json!({
                APK_PARSE_FAILED_FIELD: APK_PARSER_VERSION,
            }))
        };

        // Stale rows first in listing order, then the unindexed ones.
        let mut artifacts = Vec::new();
        for _ in 0..APK_BACKFILL_MAX_PER_REQUEST {
            artifacts.push(stale());
        }
        artifacts.push(current());
        artifacts.push(failed());
        for _ in 0..3 {
            artifacts.push(unindexed());
        }

        let selected = select_apk_backfill(&artifacts);
        assert_eq!(selected.len(), APK_BACKFILL_MAX_PER_REQUEST);
        let first_unindexed = APK_BACKFILL_MAX_PER_REQUEST + 2;
        assert_eq!(
            &selected[..3],
            &[first_unindexed, first_unindexed + 1, first_unindexed + 2],
            "unindexed packages must take the budget before stale ones"
        );
        assert_eq!(
            &selected[3..],
            &(0..APK_BACKFILL_MAX_PER_REQUEST - 3).collect::<Vec<_>>()[..],
            "stale rows fill the rest of the budget in listing order"
        );
        assert!(!selected.contains(&APK_BACKFILL_MAX_PER_REQUEST));
        assert!(!selected.contains(&(APK_BACKFILL_MAX_PER_REQUEST + 1)));

        assert!(select_apk_backfill(&[current(), failed()]).is_empty());
    }

    /// An artifact with no metadata at all is what the backfill is for.
    #[test]
    fn test_needs_backfill_is_true_when_unindexed() {
        assert!(needs_apk_backfill(&alpine_artifact(serde_json::json!({}))));
    }

    /// The heart of the DoS fix: once this parser has failed on an artifact's
    /// bytes, it must not fetch and re-parse them on every later index request.
    #[test]
    fn test_needs_backfill_is_false_after_a_recorded_parse_failure() {
        let artifact = alpine_artifact(serde_json::json!({
            APK_PARSE_FAILED_FIELD: APK_PARSER_VERSION,
        }));
        assert!(
            !needs_apk_backfill(&artifact),
            "an artifact this parser already failed on would be re-read forever"
        );
    }

    /// The marker is scoped to the parser that produced it: a newer parser — an
    /// apk v3 reader, say — retries everything an older one gave up on.
    #[test]
    fn test_needs_backfill_is_true_when_marker_predates_this_parser() {
        let artifact = alpine_artifact(serde_json::json!({
            APK_PARSE_FAILED_FIELD: APK_PARSER_VERSION - 1,
        }));
        assert!(
            needs_apk_backfill(&artifact),
            "a parser that may now understand these bytes must retry them"
        );
    }

    /// A marker left by a *newer* parser is honoured after a rollback: if a
    /// better parser could not read the package, this one cannot either.
    #[test]
    fn test_needs_backfill_is_false_when_marker_is_from_a_newer_parser() {
        let artifact = alpine_artifact(serde_json::json!({
            APK_PARSE_FAILED_FIELD: APK_PARSER_VERSION + 1,
        }));
        assert!(!needs_apk_backfill(&artifact));
    }

    /// A truncated read still has to bound the re-reads: the artifact is not
    /// fetched again while the window is the same size that already fell short.
    #[test]
    fn test_needs_backfill_is_false_after_a_recorded_truncated_read() {
        let artifact = alpine_artifact(serde_json::json!({
            APK_PARSE_TRUNCATED_FIELD: APK_BACKFILL_HEAD_BYTES as i64,
        }));
        assert!(
            !needs_apk_backfill(&artifact),
            "an artifact whose head window already fell short would be re-read forever"
        );
    }

    /// The truncated marker is scoped to the window that produced it, so it
    /// records the artifact without condemning it: widening the window retries
    /// every package whose control segment was out of reach.
    #[test]
    fn test_needs_backfill_is_true_when_truncation_predates_a_wider_window() {
        let artifact = alpine_artifact(serde_json::json!({
            APK_PARSE_TRUNCATED_FIELD: (APK_BACKFILL_HEAD_BYTES as i64) / 2,
        }));
        assert!(
            needs_apk_backfill(&artifact),
            "a wider window may now reach the control segment and must retry"
        );
    }

    /// A failure marker never overrides a current index entry that is actually
    /// present.
    #[test]
    fn test_indexed_artifact_is_not_read_even_if_marked_failed() {
        let artifact = alpine_artifact(serde_json::json!({
            "apk_checksum": MARKER_APK_APK_TOOLS_CHECKSUM,
            APK_INDEX_FIELDS_FIELD: APK_INDEX_FIELDS_VERSION,
            APK_PARSE_FAILED_FIELD: APK_PARSER_VERSION - 1,
        }));
        assert!(!needs_apk_backfill(&artifact));
    }

    fn alpine_artifact(metadata: serde_json::Value) -> AlpineArtifact {
        AlpineArtifact {
            id: uuid::Uuid::nil(),
            path: "v3.21/main/aarch64/dtf-marker-1.0-r0.apk".to_string(),
            name: "dtf-marker".to_string(),
            version: Some("1.0-r0".to_string()),
            size_bytes: MARKER_APK.len() as i64,
            checksum_sha256: "8e37c3d1bd0d0b061c509aabe0a34be30f794936b3e502e0db29422233452317"
                .to_string(),
            storage_key: "alpine/repo/v3.21/main/aarch64/dtf-marker-1.0-r0.apk".to_string(),
            metadata: Some(metadata),
        }
    }

    /// Read the `<key>:` line values out of an APKINDEX text block.
    fn index_field(text: &str, key: &str) -> Option<String> {
        text.lines()
            .find_map(|l| l.strip_prefix(&format!("{}:", key)))
            .map(|v| v.to_string())
    }

    // -----------------------------------------------------------------------
    // C: checksum — the apk-native package checksum
    // -----------------------------------------------------------------------

    #[test]
    fn test_apk_checksum_matches_apk_tools_output() {
        assert_eq!(marker_apk_info().checksum, MARKER_APK_APK_TOOLS_CHECKSUM);
    }

    #[test]
    fn test_apk_checksum_has_q1_base64_shape() {
        let checksum = marker_apk_info().checksum;
        let re = regex::Regex::new(r"^Q1[A-Za-z0-9+/]+=*$").unwrap();
        assert!(re.is_match(&checksum), "unexpected C: value {}", checksum);
        // Q1 + base64 of a 20-byte SHA1 digest.
        assert_eq!(checksum.len(), 2 + 28);
    }

    #[test]
    fn test_apk_checksum_is_sha1_of_control_segment_not_sha256_hex() {
        let checksum = marker_apk_info().checksum;
        // Regression guard for the original bug: a bare hex SHA256 of the file.
        assert!(!checksum.contains(&sha256_hex(MARKER_APK)));
        assert!(checksum.starts_with("Q1"));
    }

    #[test]
    fn test_apk_control_checksum_known_digest() {
        // "Q1" + base64(SHA1(b"")) — SHA1 of empty input is da39a3ee...
        assert_eq!(apk_control_checksum(b""), "Q12jmj7l5rSw0yVb/vlWAYkK/YBwk=");
    }

    #[test]
    fn test_apk_checksum_covers_control_segment_only() {
        // The digest input is the control segment, so changing the *data* segment
        // (the tail of the file) must not move the checksum.
        let (control, _) = apk_control_segment(MARKER_APK).expect("control segment");
        let control_end = control.as_ptr() as usize - MARKER_APK.as_ptr() as usize + control.len();
        assert!(control_end < MARKER_APK.len(), "data segment should follow");

        let mut mutated = MARKER_APK.to_vec();
        let last = mutated.len() - 1;
        mutated[last] ^= 0xff;
        assert_eq!(
            parse_apk_package(&mutated).map(|i| i.checksum),
            Some(MARKER_APK_APK_TOOLS_CHECKSUM.to_string())
        );
    }

    // -----------------------------------------------------------------------
    // .PKGINFO parsing (I: and friends)
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_apk_package_reads_installed_size() {
        let info = marker_apk_info();
        assert_eq!(info.pkginfo.installed_size, Some(MARKER_APK_INSTALLED_SIZE));
        assert!(info.pkginfo.installed_size.unwrap() > 0);
    }

    #[test]
    fn test_parse_apk_package_reads_pkginfo_fields() {
        let info = marker_apk_info().pkginfo;
        assert_eq!(
            info.description.as_deref(),
            Some("DTF format-conformance marker")
        );
        assert_eq!(info.url.as_deref(), Some("https://example.com"));
        assert_eq!(info.license.as_deref(), Some("MIT"));
        assert_eq!(info.origin.as_deref(), Some("dtf-marker"));
        assert_eq!(info.maintainer.as_deref(), Some("dtf <dtf@example.com>"));
        assert!(info.build_time.is_some());
    }

    #[test]
    fn test_parse_pkginfo_collects_repeated_and_skips_comments() {
        let info = parse_pkginfo(
            "# Generated by abuild\n\
             pkgname = busybox\n\
             size = 927849\n\
             builddate = 1763903404\n\
             commit = 284d827a\n\
             depend = so:libc.musl-aarch64.so.1\n\
             depend = so:libz.so.1\n\
             provides = cmd:busybox=1.37.0-r14\n\
             # automatically detected:\n\
             datahash = a2922bb6\n",
        );
        assert_eq!(info.installed_size, Some(927_849));
        assert_eq!(info.build_time, Some(1_763_903_404));
        assert_eq!(info.commit.as_deref(), Some("284d827a"));
        assert_eq!(
            info.depends,
            vec!["so:libc.musl-aarch64.so.1", "so:libz.so.1"]
        );
        assert_eq!(info.provides, vec!["cmd:busybox=1.37.0-r14"]);
    }

    /// The fields #5254 found missing, read the way abuild writes them: the
    /// identity, `provider_priority`, and `install_if` as one line of
    /// whitespace-separated entries (a repeated line appends, as in apk-tools).
    #[test]
    fn test_parse_pkginfo_reads_identity_provider_priority_and_install_if() {
        let info = parse_pkginfo(
            "pkgname = postgresql18\n\
             pkgver = 18.6-r0\n\
             provider_priority = 18\n\
             replaces = postgresql\n\
             install_if = docs   7zip=26.01-r0\n\
             install_if = bash-completion\n",
        );
        assert_eq!(info.name.as_deref(), Some("postgresql18"));
        assert_eq!(info.version.as_deref(), Some("18.6-r0"));
        assert_eq!(info.provider_priority, Some(18));
        assert_eq!(
            info.install_if,
            vec!["docs", "7zip=26.01-r0", "bash-completion"]
        );
    }

    /// A `provider_priority` apk-tools could not store (not a u16) is dropped
    /// rather than emitted as a `k:` apk would misread.
    #[test]
    fn test_parse_pkginfo_ignores_unrepresentable_provider_priority() {
        for value in ["-1", "65536", "high"] {
            let info = parse_pkginfo(&format!("provider_priority = {value}\n"));
            assert_eq!(info.provider_priority, None, "{value}");
        }
    }

    /// The real nginx-openrc package: `provider_priority = 100`,
    /// `install_if = openrc nginx=1.30.6-r0`.
    #[test]
    fn test_parse_apk_package_reads_real_provider_priority_and_install_if() {
        let info = parse_apk_package(OPENRC_APK)
            .expect("nginx-openrc should parse")
            .pkginfo;
        assert_eq!(info.name.as_deref(), Some("nginx-openrc"));
        assert_eq!(info.version.as_deref(), Some("1.30.6-r0"));
        assert_eq!(info.provider_priority, Some(100));
        assert_eq!(info.install_if, vec!["openrc", "nginx=1.30.6-r0"]);
    }

    #[test]
    fn test_parse_pkginfo_ignores_empty_and_malformed_lines() {
        let info = parse_pkginfo("\ncommit = \nnot a field\nsize = notanumber\n");
        assert_eq!(info.commit, None);
        assert_eq!(info.installed_size, None);
    }

    #[test]
    fn test_parse_apk_package_rejects_non_apk_bytes() {
        assert!(parse_apk_package(b"not a gzip stream at all").is_none());
        assert!(parse_apk_package(&[]).is_none());
    }

    #[test]
    fn test_parse_apk_package_rejects_gzip_without_pkginfo() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut encoder, &[0u8; 1024]).unwrap();
        let gz = encoder.finish().unwrap();
        assert!(parse_apk_package(&gz).is_none());
    }

    #[test]
    fn test_read_gzip_member_stops_at_member_boundary() {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        std::io::Write::write_all(&mut encoder, b"first member").unwrap();
        let mut data = encoder.finish().unwrap();
        let first_len = data.len();
        data.extend_from_slice(b"trailing bytes of the next segment");

        let (consumed, inflated) = read_gzip_member(&data).expect("member");
        assert_eq!(consumed, first_len);
        assert_eq!(inflated, b"first member");
    }

    #[test]
    fn test_read_gzip_member_walks_the_apk_segments() {
        // [signature][control][data] — each member accounted for exactly once.
        let mut offset = 0usize;
        let mut segments = 0;
        while offset < MARKER_APK.len() {
            let (len, _) = read_gzip_member(&MARKER_APK[offset..]).expect("gzip member");
            offset += len;
            segments += 1;
        }
        assert_eq!(offset, MARKER_APK.len());
        assert_eq!(segments, 3);
    }

    // -----------------------------------------------------------------------
    // APKINDEX text generation
    // -----------------------------------------------------------------------

    #[test]
    fn test_generate_apkindex_text_emits_apk_checksum_and_size() {
        let metadata = build_alpine_artifact_metadata(
            "dtf-marker",
            "1.0-r0",
            "aarch64",
            "v3.21",
            "main",
            "dtf-marker-1.0-r0.apk",
            Some(&marker_apk_info()),
        );
        let text = generate_apkindex_text(&[alpine_artifact(metadata)], "aarch64");

        assert_eq!(
            index_field(&text, "C").as_deref(),
            Some(MARKER_APK_APK_TOOLS_CHECKSUM)
        );
        assert_eq!(
            index_field(&text, "I").as_deref(),
            Some(MARKER_APK_INSTALLED_SIZE.to_string().as_str())
        );
        assert_ne!(index_field(&text, "I").as_deref(), Some("0"));
        assert_eq!(index_field(&text, "P").as_deref(), Some("dtf-marker"));
        assert_eq!(index_field(&text, "V").as_deref(), Some("1.0-r0"));
        assert_eq!(index_field(&text, "A").as_deref(), Some("aarch64"));
        assert_eq!(
            index_field(&text, "S").as_deref(),
            Some(MARKER_APK.len().to_string().as_str())
        );
        assert_eq!(index_field(&text, "o").as_deref(), Some("dtf-marker"));
        assert_eq!(
            index_field(&text, "m").as_deref(),
            Some("dtf <dtf@example.com>")
        );
        assert!(text.ends_with("\n\n"));
    }

    #[test]
    fn test_generate_apkindex_text_skips_entry_without_apk_checksum() {
        // A package stored before the checksum was recorded must not poison the
        // whole index: apk-tools rejects an index entry it cannot key.
        let metadata = serde_json::json!({ "name": "legacy", "version": "1.0-r0" });
        let text = generate_apkindex_text(&[alpine_artifact(metadata)], "aarch64");
        assert!(text.is_empty(), "unexpected index text: {}", text);
    }

    #[test]
    fn test_generate_apkindex_text_never_emits_bare_sha256() {
        let metadata = build_alpine_artifact_metadata(
            "dtf-marker",
            "1.0-r0",
            "aarch64",
            "v3.21",
            "main",
            "dtf-marker-1.0-r0.apk",
            Some(&marker_apk_info()),
        );
        let artifact = alpine_artifact(metadata);
        let sha256 = artifact.checksum_sha256.clone();
        let text = generate_apkindex_text(&[artifact], "aarch64");
        assert!(!text.contains(&sha256));
        assert!(text.starts_with("C:Q1"));
    }

    #[test]
    fn test_generate_apkindex_text_joins_depends_and_provides() {
        let mut info = marker_apk_info();
        info.pkginfo.depends = vec!["so:libc.musl-aarch64.so.1".into(), "so:libz.so.1".into()];
        info.pkginfo.provides = vec!["cmd:dtf".into()];
        let metadata = build_alpine_artifact_metadata(
            "dtf-marker",
            "1.0-r0",
            "aarch64",
            "v3.21",
            "main",
            "dtf-marker-1.0-r0.apk",
            Some(&info),
        );
        let text = generate_apkindex_text(&[alpine_artifact(metadata)], "aarch64");
        assert_eq!(
            index_field(&text, "D").as_deref(),
            Some("so:libc.musl-aarch64.so.1 so:libz.so.1")
        );
        assert_eq!(index_field(&text, "p").as_deref(), Some("cmd:dtf"));
    }

    /// The stanza generated from the real nginx-openrc bytes is byte for byte
    /// the one in Alpine's own index: `k:` after `c:`, `i:` last.
    #[test]
    fn test_generate_apkindex_text_matches_upstream_stanza_with_k_and_i() {
        let info = parse_apk_package(OPENRC_APK).expect("nginx-openrc should parse");
        let filename = "nginx-openrc-1.30.6-r0.apk";
        let metadata = build_alpine_artifact_metadata(
            "nginx-openrc",
            "1.30.6-r0",
            "x86_64",
            "v3.24",
            "main",
            filename,
            Some(&info),
        );
        let mut artifact = alpine_artifact(metadata);
        artifact.path = format!("v3.24/main/x86_64/{filename}");
        artifact.size_bytes = OPENRC_APK.len() as i64;

        assert_eq!(
            generate_apkindex_text(&[artifact], "x86_64"),
            OPENRC_APK_UPSTREAM_STANZA
        );
    }

    /// Field placement for a package with every optional field: the order
    /// `apk index` writes, `C P V A S I T U L o m t c k D p i`.
    #[test]
    fn test_generate_apkindex_text_places_k_before_depends_and_i_last() {
        let mut info = marker_apk_info();
        info.pkginfo.commit = Some("284d827a".into());
        info.pkginfo.provider_priority = Some(18);
        info.pkginfo.depends = vec!["tzdata".into()];
        info.pkginfo.provides = vec!["postgresql".into()];
        info.pkginfo.install_if = vec!["docs".into(), "dtf-marker=1.0-r0".into()];
        let metadata = build_alpine_artifact_metadata(
            "dtf-marker",
            "1.0-r0",
            "aarch64",
            "v3.21",
            "main",
            "dtf-marker-1.0-r0.apk",
            Some(&info),
        );
        let text = generate_apkindex_text(&[alpine_artifact(metadata)], "aarch64");
        let keys: String = text
            .lines()
            .filter_map(|l| l.split_once(':').map(|(k, _)| k))
            .collect();
        assert_eq!(keys, "CPVASITULomtckDpi", "{text}");
        assert_eq!(index_field(&text, "k").as_deref(), Some("18"));
        assert_eq!(
            index_field(&text, "i").as_deref(),
            Some("docs dtf-marker=1.0-r0")
        );
    }

    /// apk-tools leaves `k:` and `i:` out for a package without them (and `k:`
    /// for the default priority 0), so no empty line is emitted either.
    #[test]
    fn test_generate_apkindex_text_omits_absent_k_and_i() {
        let mut info = marker_apk_info();
        info.pkginfo.provider_priority = Some(0);
        let metadata = build_alpine_artifact_metadata(
            "dtf-marker",
            "1.0-r0",
            "aarch64",
            "v3.21",
            "main",
            "dtf-marker-1.0-r0.apk",
            Some(&info),
        );
        let text = generate_apkindex_text(&[alpine_artifact(metadata)], "aarch64");
        assert_eq!(index_field(&text, "k"), None, "{text}");
        assert_eq!(index_field(&text, "i"), None, "{text}");
    }

    /// #5254: an artifact uploaded through the generic endpoint has its columns
    /// filled positionally from the path (`v3.24` / `main`). Once its `.PKGINFO`
    /// has been parsed, the index lists it under the package's own identity.
    #[test]
    fn test_index_identity_prefers_pkginfo_over_artifact_columns() {
        let mut fields = apk_info_metadata_fields(&marker_apk_info());
        // As the generic-upload backfill recorded it: no `name`/`version` keys.
        fields.remove("name");
        fields.remove("version");
        let mut artifact = alpine_artifact(serde_json::Value::Object(fields));
        artifact.name = "v3.24".into();
        artifact.version = Some("main".into());

        assert_eq!(
            apk_index_identity(&artifact),
            ("dtf-marker".to_string(), "1.0-r0".to_string())
        );
        let text = generate_apkindex_text(&[artifact], "aarch64");
        assert_eq!(index_field(&text, "P").as_deref(), Some("dtf-marker"));
        assert_eq!(index_field(&text, "V").as_deref(), Some("1.0-r0"));
    }

    /// `pkgname`/`pkgver` also win over upload-time `name`/`version` metadata
    /// that disagrees with the package.
    #[test]
    fn test_index_identity_prefers_pkginfo_over_upload_metadata() {
        let metadata = build_alpine_artifact_metadata(
            "v3.24",
            "main",
            "aarch64",
            "v3.24",
            "main",
            "dtf-marker-1.0-r0.apk",
            Some(&marker_apk_info()),
        );
        assert_eq!(
            apk_index_identity(&alpine_artifact(metadata)),
            ("dtf-marker".to_string(), "1.0-r0".to_string())
        );
    }

    /// Before the heal reaches a pre-fix row (metadata without `pkgname` or
    /// `name`), the file name is preferred to the positional columns; with no
    /// usable file name the columns are the last resort.
    #[test]
    fn test_index_identity_falls_back_to_filename_then_columns() {
        let mut artifact = alpine_artifact(serde_json::json!({
            "apk_checksum": MARKER_APK_APK_TOOLS_CHECKSUM,
        }));
        artifact.path = "v3.24/main/x86_64/nginx-1.30.6-r0.apk".into();
        artifact.name = "v3.24".into();
        artifact.version = Some("main".into());
        assert_eq!(
            apk_index_identity(&artifact),
            ("nginx".to_string(), "1.30.6-r0".to_string())
        );

        artifact.path = "v3.24/main/x86_64/not-a-package".into();
        assert_eq!(
            apk_index_identity(&artifact),
            ("v3.24".to_string(), "main".to_string())
        );

        artifact.version = None;
        artifact.metadata = None;
        assert_eq!(
            apk_index_identity(&artifact),
            ("v3.24".to_string(), "0".to_string())
        );

        // Upload-time `name` without a `version` falls back to the column.
        let mut artifact = alpine_artifact(serde_json::json!({ "name": "dtf-marker" }));
        artifact.version = Some("1.0-r0".into());
        assert_eq!(
            apk_index_identity(&artifact),
            ("dtf-marker".to_string(), "1.0-r0".to_string())
        );
    }

    /// Only a complete, index-representable `.PKGINFO` identity is used.
    #[test]
    fn test_apk_package_identity_requires_both_halves_in_charset() {
        let info = |name: Option<&str>, version: Option<&str>| ApkPkgInfo {
            name: name.map(str::to_string),
            version: version.map(str::to_string),
            ..ApkPkgInfo::default()
        };
        assert_eq!(
            apk_package_identity(&info(Some("nginx"), Some("1.30.6-r0"))),
            Some(("nginx", "1.30.6-r0"))
        );
        assert_eq!(apk_package_identity(&info(Some("nginx"), None)), None);
        assert_eq!(apk_package_identity(&info(None, Some("1.0"))), None);
        assert_eq!(
            apk_package_identity(&info(Some("bad name"), Some("1.0"))),
            None
        );
    }

    /// The native upload stores the package under its `.PKGINFO` identity and
    /// falls back to the file name when the package did not parse.
    #[test]
    fn test_resolve_upload_identity() {
        let from_filename = || ("renamed".to_string(), "9.9-r0".to_string());
        let info = marker_apk_info();
        assert_eq!(
            resolve_upload_identity("renamed-9.9-r0.apk", from_filename(), Some(&info)),
            ("dtf-marker".to_string(), "1.0-r0".to_string())
        );
        assert_eq!(
            resolve_upload_identity(
                "dtf-marker-1.0-r0.apk",
                ("dtf-marker".into(), "1.0-r0".into()),
                Some(&info)
            ),
            ("dtf-marker".to_string(), "1.0-r0".to_string())
        );
        assert_eq!(
            resolve_upload_identity("renamed-9.9-r0.apk", from_filename(), None),
            from_filename()
        );
    }

    // -----------------------------------------------------------------------
    // artifact metadata
    // -----------------------------------------------------------------------

    /// Everything #5254 needs is recorded, with the field-set marker.
    #[test]
    fn test_apk_info_metadata_fields_record_identity_k_i_and_marker() {
        let info = parse_apk_package(OPENRC_APK).expect("nginx-openrc should parse");
        let fields = apk_info_metadata_fields(&info);
        assert_eq!(fields["pkgname"], serde_json::json!("nginx-openrc"));
        assert_eq!(fields["pkgver"], serde_json::json!("1.30.6-r0"));
        assert_eq!(fields["provider_priority"], serde_json::json!(100));
        assert_eq!(
            fields["install_if"],
            serde_json::json!("openrc nginx=1.30.6-r0")
        );
        assert_eq!(
            fields[APK_INDEX_FIELDS_FIELD],
            serde_json::json!(APK_INDEX_FIELDS_VERSION)
        );
        assert!(!fields.contains_key("replaces"));
    }

    #[test]
    fn test_build_alpine_artifact_metadata_carries_apk_fields() {
        let metadata = build_alpine_artifact_metadata(
            "dtf-marker",
            "1.0-r0",
            "aarch64",
            "v3.21",
            "main",
            "dtf-marker-1.0-r0.apk",
            Some(&marker_apk_info()),
        );
        assert_eq!(
            metadata["apk_checksum"],
            serde_json::json!(MARKER_APK_APK_TOOLS_CHECKSUM)
        );
        assert_eq!(
            metadata["installed_size"],
            serde_json::json!(MARKER_APK_INSTALLED_SIZE)
        );
        assert_eq!(metadata["name"], serde_json::json!("dtf-marker"));
        assert_eq!(metadata["arch"], serde_json::json!("aarch64"));
    }

    #[test]
    fn test_build_alpine_artifact_metadata_without_parsed_package() {
        let metadata = build_alpine_artifact_metadata(
            "mystery",
            "1.0-r0",
            "aarch64",
            "v3.21",
            "main",
            "mystery-1.0-r0.apk",
            None,
        );
        assert_eq!(metadata.get("apk_checksum"), None);
        assert_eq!(metadata["name"], serde_json::json!("mystery"));
    }

    #[test]
    fn test_has_apk_checksum() {
        assert!(has_apk_checksum(&alpine_artifact(
            serde_json::json!({ "apk_checksum": "Q1abc" })
        )));
        assert!(!has_apk_checksum(&alpine_artifact(
            serde_json::json!({ "apk_checksum": "" })
        )));
        assert!(!has_apk_checksum(&alpine_artifact(serde_json::json!({}))));
    }

    // -----------------------------------------------------------------------
    // Test-local helper. KNOWN RESIDUAL (#2657): duplicates the inline
    // Content-Disposition parsing in production upload handlers.
    // -----------------------------------------------------------------------

    /// Extract filename from a Content-Disposition header value.
    fn extract_filename_from_content_disposition(value: &str) -> Option<String> {
        value
            .split("filename=")
            .nth(1)
            .map(|f| f.trim_matches('"').trim_matches('\'').to_string())
    }

    #[test]
    fn test_parse_apk_filename_simple() {
        let result = parse_apk_filename("curl-8.5.0-r0.apk");
        assert_eq!(result, Some(("curl".to_string(), "8.5.0-r0".to_string())));
    }

    #[test]
    fn test_parse_apk_filename_hyphenated_name() {
        let result = parse_apk_filename("my-app-1.2.3-r1.apk");
        assert_eq!(result, Some(("my-app".to_string(), "1.2.3-r1".to_string())));
    }

    #[test]
    fn test_parse_apk_filename_complex() {
        let result = parse_apk_filename("libxml2-dev-2.12.4-r0.apk");
        assert_eq!(
            result,
            Some(("libxml2-dev".to_string(), "2.12.4-r0".to_string()))
        );
    }

    #[test]
    fn test_parse_apk_filename_invalid() {
        assert_eq!(parse_apk_filename("notanapk.txt"), None);
        assert_eq!(parse_apk_filename("bad.apk"), None);
        assert_eq!(parse_apk_filename(""), None);
    }

    #[test]
    fn test_sha256_hex() {
        let hash = sha256_hex(b"hello");
        assert_eq!(
            hash,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
    }

    #[test]
    fn test_generate_apkindex_text_empty() {
        let text = generate_apkindex_text(&[], "x86_64");
        assert!(text.is_empty());
    }

    // -----------------------------------------------------------------------
    // apk-verifiable index signing (#3021)
    //
    // These pin the three properties apk-tools actually checks. They were
    // derived from `abuild-sign` + apk-tools output rather than from this
    // implementation: a reference `APKINDEX.tar.gz` signed by `abuild-sign`
    // (apk-tools 2.14, alpine:3.20) decomposes into a 2-gzip-member file whose
    // signature member inflates to exactly 1024 tar bytes for a 256-byte
    // signature, whose tail is byte-identical to the unsigned index, and whose
    // signature verifies with `openssl dgst -verify` against those tail bytes.
    // The digest is SHA-256 under a `.SIGN.RSA256.` entry since #6813.
    // -----------------------------------------------------------------------

    const SAMPLE_APKINDEX: &str =
        "C:Q1abc\nP:curl\nV:8.5.0-r0\nA:x86_64\nS:1234\nI:5678\nT:tool\nL:MIT\n\n";

    /// A 2048-bit RSA key pair, as `(private, public)`.
    fn test_rsa_keypair() -> (rsa::RsaPrivateKey, rsa::RsaPublicKey) {
        let mut rng = rsa::rand_core::OsRng;
        let private = rsa::RsaPrivateKey::new(&mut rng, 2048).expect("keygen");
        let public = rsa::RsaPublicKey::from(&private);
        (private, public)
    }

    /// Sign exactly the way `SigningService::sign_apk_index` does: RSA PKCS#1
    /// v1.5 over SHA-256.
    fn sign_sha256(private: &rsa::RsaPrivateKey, data: &[u8]) -> Vec<u8> {
        use rsa::signature::{SignatureEncoding, Signer};
        rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(private.clone())
            .sign(data)
            .to_bytes()
            .to_vec()
    }

    /// Inflate only the FIRST gzip member of `bytes` and report how many
    /// compressed bytes that member consumed.
    ///
    /// `GzDecoder` (unlike `MultiGzDecoder`) stops at the end of one member,
    /// which is exactly the segment boundary apk's multipart reader uses.
    fn first_gzip_member(bytes: &[u8]) -> (Vec<u8>, usize) {
        // `bufread` (not `read`) so the source slice is advanced by exactly the
        // bytes the member consumed — a `BufReader` in between would read ahead
        // into the next member and lose the boundary.
        let mut src: &[u8] = bytes;
        let mut decoder = flate2::bufread::GzDecoder::new(&mut src);
        let mut inflated = Vec::new();
        decoder.read_to_end(&mut inflated).expect("inflate member");
        drop(decoder);
        // Whatever the decoder did not consume belongs to the next member.
        (inflated, bytes.len() - src.len())
    }

    #[test]
    fn unsigned_apkindex_is_a_single_index_entry() {
        let segment = build_apkindex_segment(SAMPLE_APKINDEX, 0).expect("build index");
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&segment[..]));
        let names: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["APKINDEX".to_string()]);
    }

    #[test]
    fn empty_apkindex_still_produces_a_valid_archive() {
        let segment = build_apkindex_segment("", 0).expect("build index");
        assert!(!segment.is_empty());
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&segment[..]));
        assert_eq!(archive.entries().unwrap().count(), 1);
    }

    /// The signature must travel as its own leading gzip stream, and the index
    /// segment must survive into the served bytes untouched — apk verifies the
    /// signature against those exact compressed bytes.
    #[test]
    fn signed_apkindex_is_a_signature_stream_prepended_to_the_index() {
        let index = build_apkindex_segment(SAMPLE_APKINDEX, 0).expect("build index");
        let sig_segment = build_apk_signature_segment(&[0x5au8; 256], 0).expect("build sig");
        let signed = assemble_apkindex(index.clone(), Some(sig_segment.clone()));

        let (_, first_len) = first_gzip_member(&signed);
        assert_eq!(
            first_len,
            sig_segment.len(),
            "the first gzip member must be the signature segment"
        );
        assert_eq!(
            &signed[first_len..],
            &index[..],
            "the bytes after the signature stream must be the signed index, unmodified"
        );
    }

    /// `abuild-tar --cut`: the signature tar ends after the padded entry, with
    /// no end-of-archive blocks. A 256-byte signature therefore inflates to
    /// exactly 512 (header) + 512 (padded content) bytes. Trailing zero blocks
    /// would stop apk's tar reader before it reached the index entry.
    #[test]
    fn signature_segment_tar_is_cut_after_the_entry() {
        let segment = build_apk_signature_segment(&[0x11u8; 256], 0).expect("build sig");
        let (tar_bytes, _) = first_gzip_member(&segment);

        assert_eq!(tar_bytes.len(), 1024, "expected header + one padded block");
        assert_eq!(&tar_bytes[512..512 + 256], &[0x11u8; 256][..]);
        assert!(
            tar_bytes[512 + 256..].iter().all(|b| *b == 0),
            "content must be zero-padded to the block size"
        );

        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&segment[..]));
        let entries: Vec<(String, u64)> = archive
            .entries()
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.path().unwrap().to_string_lossy().into_owned(),
                    e.header().size().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            entries,
            vec![(".SIGN.RSA256.artifact-keeper.rsa.pub".to_string(), 256)]
        );
    }

    /// The end-to-end contract, checked the way apk-tools checks it: RSA
    /// PKCS#1 v1.5 / SHA-256 over the compressed bytes of the index segment.
    ///
    /// Fails on the pre-#3021 implementation, which signed the *uncompressed*
    /// APKINDEX text with SHA-256 and buried the result inside the index tar.
    #[test]
    fn served_signature_verifies_the_way_apk_verifies_it() {
        use rsa::signature::Verifier;

        let (private, public) = test_rsa_keypair();
        let index = build_apkindex_segment(SAMPLE_APKINDEX, 0).expect("build index");
        let signature = sign_sha256(&private, &index);
        let signed = assemble_apkindex(
            index.clone(),
            Some(build_apk_signature_segment(&signature, 0).expect("build sig")),
        );

        // Recover the signature the way apk does: read the leading segment's
        // single tar entry, then verify it over everything that follows.
        let (first_len, recovered) = {
            let (_, len) = first_gzip_member(&signed);
            let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&signed[..len]));
            let mut entry = archive.entries().unwrap().next().unwrap().unwrap();
            assert!(entry
                .path()
                .unwrap()
                .to_string_lossy()
                .starts_with(".SIGN.RSA256."));
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes).unwrap();
            (len, bytes)
        };

        let signed_bytes = &signed[first_len..];
        let verifying = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(public.clone());
        verifying
            .verify(
                signed_bytes,
                &rsa::pkcs1v15::Signature::try_from(recovered.as_slice()).unwrap(),
            )
            .expect("apk verifies SHA-256 over the compressed index segment");

        // The digest is not interchangeable: apk maps the `RSA256` infix to
        // SHA-256 only, so a SHA-1 signature under the same entry name fails.
        let sha1_verifier = rsa::pkcs1v15::VerifyingKey::<sha1::Sha1>::new(public);
        assert!(
            sha1_verifier
                .verify(
                    signed_bytes,
                    &rsa::pkcs1v15::Signature::try_from(recovered.as_slice()).unwrap(),
                )
                .is_err(),
            "the signature must be a SHA-256 signature, not a SHA-1 one"
        );
    }

    /// Regression pin for the shape #3021 reported: the signature must NOT be
    /// an extra member of the index tar. apk digests the index segment as it
    /// stands, so a `.SIGN.*` entry inside it changes the signed bytes and can
    /// never verify.
    #[test]
    fn signature_is_not_an_entry_inside_the_index_tar() {
        let index = build_apkindex_segment(SAMPLE_APKINDEX, 0).expect("build index");
        let signed = assemble_apkindex(
            index,
            Some(build_apk_signature_segment(&[7u8; 256], 0).expect("build sig")),
        );

        // Skip the signature segment and inspect the index segment alone.
        let (_, first_len) = first_gzip_member(&signed);
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(&signed[first_len..]));
        let names: Vec<String> = archive
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["APKINDEX".to_string()]);
    }

    #[test]
    fn apkindex_build_failure_is_a_500() {
        let resp = apkindex_build_error(
            "the APKINDEX archive",
            std::io::Error::other("disk went away"),
        );
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn tar_mtime_now_is_a_plausible_wall_clock() {
        // 2020-01-01; only a broken clock or a broken conversion lands below it.
        assert!(tar_mtime_now() > 1_577_836_800);
    }

    #[test]
    fn tar_block_padding_rounds_up_to_the_block_size() {
        assert_eq!(tar_block_padding(0), 0);
        assert_eq!(tar_block_padding(1), 511);
        assert_eq!(tar_block_padding(256), 256);
        assert_eq!(tar_block_padding(512), 0);
        assert_eq!(tar_block_padding(513), 511);
    }

    /// apk turns the signature entry's suffix into the `/etc/apk/keys/`
    /// filename it loads, and the `public_key` route publishes that same
    /// filename. Both read this constant, so this pins the value operators
    /// have already installed.
    #[test]
    fn signature_entry_name_matches_the_published_public_key_filename() {
        assert_eq!(APK_SIGNING_KEY_FILENAME, "artifact-keeper.rsa.pub");
    }

    /// Typeflag byte of every tar header in an uncompressed tar stream.
    fn tar_typeflags(tar_gz: &[u8]) -> Vec<u8> {
        let mut tar_bytes = Vec::new();
        flate2::read::GzDecoder::new(tar_gz)
            .read_to_end(&mut tar_bytes)
            .unwrap();
        let mut flags = Vec::new();
        let mut offset = 0usize;
        while offset + 512 <= tar_bytes.len() {
            let header = &tar_bytes[offset..offset + 512];
            // End-of-archive marker.
            if header.iter().all(|b| *b == 0) {
                break;
            }
            flags.push(header[156]);
            let size = std::str::from_utf8(&header[124..135])
                .ok()
                .and_then(|s| usize::from_str_radix(s.trim_end_matches([' ', '\0']).trim(), 8).ok())
                .unwrap_or(0);
            offset += 512 + size.div_ceil(512) * 512;
        }
        flags
    }

    #[test]
    fn test_apkindex_tar_entry_is_a_regular_file() {
        // apk-tools rejects the index unless the entry is typeflag '0'; a bare GNU
        // header would leave a NUL here.
        let segment = build_apkindex_segment("C:Q1abc\nP:curl\n\n", 0).unwrap();
        assert_eq!(tar_typeflags(&segment), vec![b'0']);
    }

    #[test]
    fn test_apkindex_signature_tar_entry_is_a_regular_file() {
        let segment = build_apk_signature_segment(b"sig-bytes", 0).unwrap();
        assert_eq!(tar_typeflags(&segment), vec![b'0']);
    }

    // -----------------------------------------------------------------------
    // build_alpine_artifact_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_alpine_artifact_path_basic() {
        assert_eq!(
            build_alpine_artifact_path("edge", "main", "x86_64", "curl-8.5.0-r0.apk"),
            "edge/main/x86_64/curl-8.5.0-r0.apk"
        );
    }

    #[test]
    fn test_build_alpine_artifact_path_v3() {
        assert_eq!(
            build_alpine_artifact_path("v3.18", "community", "aarch64", "nginx-1.25.4-r0.apk"),
            "v3.18/community/aarch64/nginx-1.25.4-r0.apk"
        );
    }

    #[test]
    fn test_build_alpine_artifact_path_testing() {
        assert_eq!(
            build_alpine_artifact_path("edge", "testing", "x86_64", "zsh-5.9-r0.apk"),
            "edge/testing/x86_64/zsh-5.9-r0.apk"
        );
    }

    // -----------------------------------------------------------------------
    // build_alpine_storage_key
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_alpine_storage_key_basic() {
        let repo_id = uuid::Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap();
        assert_eq!(
            build_alpine_storage_key(repo_id, "edge/main/x86_64/curl-8.5.0-r0.apk"),
            "alpine/550e8400-e29b-41d4-a716-446655440000/edge/main/x86_64/curl-8.5.0-r0.apk"
        );
    }

    // -----------------------------------------------------------------------
    // build_alpine_artifact_metadata (production builder; no apk control data)
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_alpine_metadata_basic() {
        let meta = build_alpine_artifact_metadata(
            "curl",
            "8.5.0-r0",
            "x86_64",
            "edge",
            "main",
            "curl-8.5.0-r0.apk",
            None,
        );
        assert_eq!(meta["name"], "curl");
        assert_eq!(meta["version"], "8.5.0-r0");
        assert_eq!(meta["arch"], "x86_64");
        assert_eq!(meta["branch"], "edge");
        assert_eq!(meta["repository"], "main");
        assert_eq!(meta["filename"], "curl-8.5.0-r0.apk");
    }

    #[test]
    fn test_build_alpine_metadata_different_arch() {
        let meta = build_alpine_artifact_metadata(
            "nginx",
            "1.25.4-r0",
            "aarch64",
            "v3.19",
            "community",
            "nginx-1.25.4-r0.apk",
            None,
        );
        assert_eq!(meta["arch"], "aarch64");
        assert_eq!(meta["branch"], "v3.19");
        assert_eq!(meta["repository"], "community");
    }

    // -----------------------------------------------------------------------
    // build_alpine_upload_response
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_alpine_upload_response_basic() {
        let resp = build_alpine_upload_response(
            "curl",
            "8.5.0-r0",
            "x86_64",
            "edge",
            "main",
            "abc123def456",
            1024,
        );
        assert_eq!(resp["name"], "curl");
        assert_eq!(resp["version"], "8.5.0-r0");
        assert_eq!(resp["arch"], "x86_64");
        assert_eq!(resp["branch"], "edge");
        assert_eq!(resp["repository"], "main");
        assert_eq!(resp["sha256"], "abc123def456");
        assert_eq!(resp["size"], 1024);
    }

    #[test]
    fn test_build_alpine_upload_response_zero_size() {
        let resp = build_alpine_upload_response("pkg", "1.0", "x86", "edge", "main", "hash", 0);
        assert_eq!(resp["size"], 0);
    }

    #[test]
    fn test_build_alpine_upload_response_large_size() {
        let resp = build_alpine_upload_response(
            "big-pkg",
            "2.0",
            "x86_64",
            "edge",
            "main",
            "hash",
            1_073_741_824,
        );
        assert_eq!(resp["size"], 1_073_741_824);
    }

    // -----------------------------------------------------------------------
    // escape_path_prefix (production LIKE-prefix; the old test-local
    // build_alpine_path_prefix ignored LIKE escaping — it claimed the listing
    // prefix for x86_64 is `edge/main/x86_64/`, but production escapes the `_`
    // for the SQL LIKE query)
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_alpine_path_prefix_basic() {
        assert_eq!(
            crate::api::handlers::escape_path_prefix(&["edge", "main", "x86_64"]),
            "edge/main/x86\\_64/"
        );
    }

    #[test]
    fn test_build_alpine_path_prefix_versioned() {
        assert_eq!(
            crate::api::handlers::escape_path_prefix(&["v3.18", "community", "aarch64"]),
            "v3.18/community/aarch64/"
        );
    }

    // -----------------------------------------------------------------------
    // extract_filename_from_content_disposition
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_filename_from_cd_basic() {
        assert_eq!(
            extract_filename_from_content_disposition("attachment; filename=curl-8.5.0-r0.apk"),
            Some("curl-8.5.0-r0.apk".to_string())
        );
    }

    #[test]
    fn test_extract_filename_from_cd_quoted() {
        assert_eq!(
            extract_filename_from_content_disposition("attachment; filename=\"my-pkg-1.0.apk\""),
            Some("my-pkg-1.0.apk".to_string())
        );
    }

    #[test]
    fn test_extract_filename_from_cd_single_quoted() {
        assert_eq!(
            extract_filename_from_content_disposition("attachment; filename='test.apk'"),
            Some("test.apk".to_string())
        );
    }

    #[test]
    fn test_extract_filename_from_cd_no_filename() {
        assert_eq!(
            extract_filename_from_content_disposition("attachment"),
            None
        );
    }

    #[test]
    fn test_extract_filename_from_cd_inline() {
        assert_eq!(
            extract_filename_from_content_disposition("inline; filename=data.apk"),
            Some("data.apk".to_string())
        );
    }

    // -----------------------------------------------------------------------
    // generate_apkindex_text with artifacts
    // -----------------------------------------------------------------------

    #[test]
    fn test_generate_apkindex_text_single_artifact() {
        let artifacts = vec![AlpineArtifact {
            id: uuid::Uuid::new_v4(),
            path: "edge/main/x86_64/curl-8.5.0-r0.apk".to_string(),
            name: "curl".to_string(),
            version: Some("8.5.0-r0".to_string()),
            size_bytes: 1234,
            checksum_sha256: "abc123".to_string(),
            storage_key: "alpine/xxx/edge/main/x86_64/curl-8.5.0-r0.apk".to_string(),
            metadata: Some(serde_json::json!({
                "name": "curl",
                "version": "8.5.0-r0",
                "description": "URL retrieval utility",
                "url": "https://curl.se",
                "license": "MIT",
                "depends": "libc",
                "installed_size": 5678,
                "apk_checksum": "Q1O3f05G1QIlK5QBrIDIGE0gDWKs4="
            })),
        }];
        let text = generate_apkindex_text(&artifacts, "x86_64");
        assert!(text.contains("P:curl"));
        assert!(text.contains("V:8.5.0-r0"));
        assert!(text.contains("A:x86_64"));
        assert!(text.contains("S:1234"));
        assert!(text.contains("I:5678"));
        assert!(text.contains("T:URL retrieval utility"));
        assert!(text.contains("U:https://curl.se"));
        assert!(text.contains("L:MIT"));
        assert!(text.contains("D:libc"));
        // The C: value is the apk-native checksum recorded at upload, never the
        // artifact's hex SHA256.
        assert!(text.contains("C:Q1O3f05G1QIlK5QBrIDIGE0gDWKs4="));
        assert!(!text.contains("abc123"));
    }

    #[test]
    fn test_generate_apkindex_text_multiple_artifacts() {
        let artifacts = vec![
            AlpineArtifact {
                id: uuid::Uuid::new_v4(),
                path: "edge/main/x86_64/curl-8.5.0-r0.apk".to_string(),
                name: "curl".to_string(),
                version: Some("8.5.0-r0".to_string()),
                size_bytes: 1234,
                checksum_sha256: "hash1".to_string(),
                storage_key: "key1".to_string(),
                metadata: Some(serde_json::json!({
                    "apk_checksum": "Q1O3f05G1QIlK5QBrIDIGE0gDWKs4=",
                    "installed_size": 4096,
                })),
            },
            AlpineArtifact {
                id: uuid::Uuid::new_v4(),
                path: "edge/main/x86_64/nginx-1.25.4-r0.apk".to_string(),
                name: "nginx".to_string(),
                version: Some("1.25.4-r0".to_string()),
                size_bytes: 5678,
                checksum_sha256: "hash2".to_string(),
                storage_key: "key2".to_string(),
                metadata: Some(serde_json::json!({
                    "apk_checksum": "Q1eqUIbEJ3d0FoAdQOSHqPQoUw7cQ=",
                    "installed_size": 8192,
                })),
            },
        ];
        let text = generate_apkindex_text(&artifacts, "x86_64");
        assert!(text.contains("P:curl"));
        assert!(text.contains("P:nginx"));
        // Should have two blank-line-terminated entries
        let entries: Vec<&str> = text.split("\n\n").filter(|s| !s.is_empty()).collect();
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn test_generate_apkindex_text_no_depends() {
        let artifacts = vec![AlpineArtifact {
            id: uuid::Uuid::new_v4(),
            path: "edge/main/x86_64/busybox-1.36.apk".to_string(),
            name: "busybox".to_string(),
            version: Some("1.36".to_string()),
            size_bytes: 100,
            checksum_sha256: "hash".to_string(),
            storage_key: "key".to_string(),
            metadata: Some(serde_json::json!({
                "name": "busybox",
                "version": "1.36",
                "apk_checksum": "Q1O3f05G1QIlK5QBrIDIGE0gDWKs4=",
                "installed_size": 1024,
            })),
        }];
        let text = generate_apkindex_text(&artifacts, "x86_64");
        // depends is empty, D: line should NOT be present
        assert!(!text.contains("D:"));
        assert!(text.contains("P:busybox"));
    }

    // -----------------------------------------------------------------------
    // APKINDEX field injection
    //
    // Path parameters are percent-decoded before the handler sees them, so an
    // upload URL can carry a newline into the package name. APKINDEX has no
    // escaping, so an unfiltered name would end its own `P:` line and let the
    // remainder be read as further index fields.
    // -----------------------------------------------------------------------

    #[test]
    fn test_apk_name_charset_accepts_real_alpine_names_and_versions() {
        // Sampled from Alpine v3.21 main/community, which between them use no
        // character outside this set across ~25k packages.
        for value in [
            "busybox",
            "ca-certificates",
            "py3-yaml",
            "libstdc++",
            "gcc-gnat-12",
            "1.36.1-r0",
            "3.1.4_git20240105-r2",
            "0.9.8_pre1-r0",
        ] {
            assert!(
                is_valid_apk_name_or_version(value),
                "rejected a real Alpine name/version: {}",
                value
            );
        }
    }

    #[test]
    fn test_apk_name_charset_rejects_index_control_characters() {
        for value in [
            "",
            "evil\nC:Q1deadbeef",
            "evil\rC:x",
            "has space",
            "colon:here",
            "tab\there",
        ] {
            assert!(
                !is_valid_apk_name_or_version(value),
                "accepted a name that cannot be represented in an APKINDEX: {:?}",
                value
            );
        }
    }

    /// A filename whose decoded name carries a newline is rejected outright,
    /// rather than parsed into a name that would forge index entries.
    #[test]
    fn test_parse_apk_filename_rejects_newline_in_name() {
        assert_eq!(
            parse_apk_filename("evil\nC:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:openssl-1.0-r0.apk"),
            None
        );
    }

    #[test]
    fn test_parse_apk_filename_rejects_newline_in_version() {
        assert_eq!(parse_apk_filename("pkg-1.0\nP:openssl.apk"), None);
    }

    /// The name is a prefix of the stem, so a bad character cannot be escaped by
    /// letting the parser try a later version boundary.
    #[test]
    fn test_parse_apk_filename_rejects_injection_with_multiple_version_boundaries() {
        assert_eq!(parse_apk_filename("evil\nP:x-1.2-3.0-r0.apk"), None);
    }

    /// Defence in depth for rows stored before the upload gate existed: an
    /// unrepresentable name is left out of the index rather than emitted.
    #[test]
    fn test_generate_apkindex_text_skips_entry_with_injected_name() {
        let mut artifact = alpine_artifact(serde_json::json!({
            "name": "evil\nC:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:openssl",
            "version": "1.0-r0",
            "apk_checksum": MARKER_APK_APK_TOOLS_CHECKSUM,
            "installed_size": 22,
        }));
        artifact.path = "v3.21/main/aarch64/legacy.apk".to_string();

        let text = generate_apkindex_text(&[artifact], "aarch64");

        assert!(
            !text.contains("openssl"),
            "a stored name forged an index entry: {:?}",
            text
        );
        assert_eq!(text, "", "the unrepresentable entry should be skipped");
    }

    // -----------------------------------------------------------------------
    // `I:` fail-safe
    // -----------------------------------------------------------------------

    /// `I:` is what apk allocates for the package's files. Emitting `I:0` for a
    /// package that has a valid checksum makes apk install it as an empty
    /// package, so the entry is skipped instead.
    #[test]
    fn test_generate_apkindex_text_skips_entry_with_no_installed_size() {
        let artifact = alpine_artifact(serde_json::json!({
            "apk_checksum": MARKER_APK_APK_TOOLS_CHECKSUM,
        }));

        let text = generate_apkindex_text(&[artifact], "aarch64");

        assert!(
            !text.contains("I:0"),
            "index would make apk install an empty package: {:?}",
            text
        );
        assert_eq!(text, "");
    }

    // -----------------------------------------------------------------------
    // sha256_hex with different inputs
    // -----------------------------------------------------------------------

    #[test]
    fn test_sha256_hex_empty() {
        let hash = sha256_hex(b"");
        assert_eq!(
            hash,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_sha256_hex_deterministic() {
        let h1 = sha256_hex(b"alpine package");
        let h2 = sha256_hex(b"alpine package");
        assert_eq!(h1, h2);
    }

    #[test]
    fn test_sha256_hex_different_inputs() {
        let h1 = sha256_hex(b"data1");
        let h2 = sha256_hex(b"data2");
        assert_ne!(h1, h2);
    }

    // -----------------------------------------------------------------------
    // parse_apk_filename edge cases
    // -----------------------------------------------------------------------

    #[test]
    fn test_parse_apk_filename_leading_digit() {
        // Package name starts with number but has no hyphen-digit boundary
        assert_eq!(parse_apk_filename("123pkg.apk"), None);
    }

    #[test]
    fn test_parse_apk_filename_just_dash_digit() {
        let result = parse_apk_filename("a-1.apk");
        assert_eq!(result, Some(("a".to_string(), "1".to_string())));
    }

    #[test]
    fn test_parse_apk_filename_multiple_dashes() {
        let result = parse_apk_filename("my-cool-app-2.0.0-r0.apk");
        assert_eq!(
            result,
            Some(("my-cool-app".to_string(), "2.0.0-r0".to_string()))
        );
    }

    #[test]
    fn test_parse_apk_filename_no_apk_extension() {
        assert_eq!(parse_apk_filename("curl-8.5.0-r0.tar.gz"), None);
    }

    // -----------------------------------------------------------------------
    // build_apk_index_upstream_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_apk_index_upstream_path_versioned() {
        assert_eq!(
            build_apk_index_upstream_path("v3.22", "main", "x86_64"),
            "v3.22/main/x86_64/APKINDEX.tar.gz"
        );
    }

    #[test]
    fn test_build_apk_index_upstream_path_edge() {
        assert_eq!(
            build_apk_index_upstream_path("edge", "community", "aarch64"),
            "edge/community/aarch64/APKINDEX.tar.gz"
        );
    }

    #[test]
    fn test_build_apk_index_upstream_path_testing() {
        assert_eq!(
            build_apk_index_upstream_path("v3.21", "testing", "armv7"),
            "v3.21/testing/armv7/APKINDEX.tar.gz"
        );
    }

    /// Verify the upstream path matches the real Alpine mirror structure.
    /// Given upstream_url = "https://dl-cdn.alpinelinux.org/alpine", the
    /// full URL must be:
    ///   https://dl-cdn.alpinelinux.org/alpine/v3.22/main/x86_64/APKINDEX.tar.gz
    #[test]
    fn test_build_apk_index_upstream_path_matches_alpine_mirror_structure() {
        let path = build_apk_index_upstream_path("v3.22", "main", "x86_64");
        let upstream = "https://dl-cdn.alpinelinux.org/alpine";
        let full_url = format!("{}/{}", upstream.trim_end_matches('/'), path);
        assert_eq!(
            full_url,
            "https://dl-cdn.alpinelinux.org/alpine/v3.22/main/x86_64/APKINDEX.tar.gz"
        );
    }

    // -----------------------------------------------------------------------
    // Multi-version path differentiation (#653)
    // -----------------------------------------------------------------------

    #[test]
    fn test_artifact_paths_differ_across_alpine_versions() {
        // The same package name must produce different artifact paths for
        // different Alpine versions, preventing cross-version collisions.
        let path_v322 = build_alpine_artifact_path("v3.22", "main", "x86_64", "curl-8.5.0-r0.apk");
        let path_v323 = build_alpine_artifact_path("v3.23", "main", "x86_64", "curl-8.5.0-r0.apk");
        assert_ne!(path_v322, path_v323);
        assert!(path_v322.starts_with("v3.22/"));
        assert!(path_v323.starts_with("v3.23/"));
    }

    #[test]
    fn test_artifact_path_includes_all_components() {
        let path =
            build_alpine_artifact_path("v3.21", "community", "aarch64", "nginx-1.26.0-r0.apk");
        assert_eq!(path, "v3.21/community/aarch64/nginx-1.26.0-r0.apk");
    }

    #[test]
    fn test_storage_keys_differ_across_alpine_versions() {
        let repo_id = uuid::Uuid::new_v4();
        let path_v322 =
            build_alpine_artifact_path("v3.22", "main", "x86_64", "busybox-1.37.0-r10.apk");
        let path_v323 =
            build_alpine_artifact_path("v3.23", "main", "x86_64", "busybox-1.37.0-r10.apk");
        let key_v322 = build_alpine_storage_key(repo_id, &path_v322);
        let key_v323 = build_alpine_storage_key(repo_id, &path_v323);
        assert_ne!(key_v322, key_v323);
    }

    /// #4725: an `.apk` upload to a hosted repository must queue a push sync
    /// task for a subscribed push peer, and an upload that arrives as peer
    /// replication must not be fanned back out. Fails on `main` (nothing queued).
    #[tokio::test]
    async fn alpine_upload_queues_push_sync_task_4725() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&fx.pool, fx.repo_id, "alpine").await;

        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::put(
                format!("/{}/v3.21/main/aarch64/repl-apk-1.0-r0.apk", fx.repo_key),
                bytes::Bytes::from_static(MARKER_APK),
            ),
        )
        .await;
        assert!(
            status.is_success(),
            "apk upload must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        // A replicated upload (as the sync worker sends it) stores the package
        // but must not queue another task.
        let app = fx.router_with_auth(super::router());
        let mut req = tdh::put(
            format!("/{}/v3.21/main/aarch64/repl-apk-2.0-r0.apk", fx.repo_key),
            bytes::Bytes::from_static(MARKER_APK),
        );
        req.headers_mut().insert(
            "x-artifact-keeper-replication",
            axum::http::HeaderValue::from_static("true"),
        );
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "replicated apk upload must succeed: {} {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        let queued = tdh::queued_push_paths(&fx.pool, peer_id, fx.repo_id).await;
        tdh::delete_push_peer(&fx.pool, peer_id).await;
        fx.teardown().await;
        assert_eq!(
            queued,
            vec!["v3.21/main/aarch64/repl-apk-1.0-r0.apk".to_string()],
            "only the client upload queues a push task; the replicated one must not"
        );
    }

    /// #5685: `store_apk`'s `storage.put` and `download_package`'s
    /// `get_stream` answered a hard-coded 500 on any storage failure. A store
    /// that is down now answers `503` with `Retry-After`, one that is full
    /// `507` without it, and neither body carries the backend's text.
    #[tokio::test]
    async fn apk_put_and_get_maps_storage_outage_and_full_without_echoing_the_error_5685() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        let published = format!("/{}/v3.21/main/aarch64/dtf-marker-1.0-r0.apk", fx.repo_key);
        let (status, body) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::put(published.clone(), bytes::Bytes::from_static(MARKER_APK)),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::CREATED,
            "publish while storage works: {}",
            String::from_utf8_lossy(&body)
        );

        for (message, want, want_body) in [
            (
                tdh::minio_unreachable_error(),
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                crate::error::STORAGE_UNAVAILABLE_MESSAGE,
            ),
            (
                tdh::minio_quota_exceeded_error(),
                axum::http::StatusCode::INSUFFICIENT_STORAGE,
                crate::error::STORAGE_FULL_MESSAGE,
            ),
        ] {
            let state =
                tdh::route_repo_to_failing_storage(&fx.pool, &fx.state, fx.repo_id, &message).await;
            let app = tdh::router_with_auth(
                super::router(),
                state.clone(),
                tdh::make_auth(fx.user_id, &fx.username),
            );
            let (status, body, headers) = tdh::send_with_headers(
                app,
                tdh::put(
                    format!("/{}/v3.21/main/aarch64/outage5685-1.0-r0.apk", fx.repo_key),
                    bytes::Bytes::from_static(MARKER_APK),
                ),
            )
            .await;
            assert_eq!(status, want, "PUT: {}", String::from_utf8_lossy(&body));
            assert_eq!(
                headers.contains_key(axum::http::header::RETRY_AFTER),
                want == axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "Retry-After only on the 503"
            );
            assert_eq!(&body[..], want_body.as_bytes());
            tdh::assert_no_storage_backend_text("alpine PUT", &body);

            let app = tdh::router_with_auth(
                super::router(),
                state.clone(),
                tdh::make_auth(fx.user_id, &fx.username),
            );
            let (status, body, headers) =
                tdh::send_with_headers(app, tdh::get(published.clone())).await;
            assert_eq!(status, want, "GET: {}", String::from_utf8_lossy(&body));
            assert_eq!(
                headers.contains_key(axum::http::header::RETRY_AFTER),
                want == axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "Retry-After only on the 503"
            );
            assert_eq!(&body[..], want_body.as_bytes());
            tdh::assert_no_storage_backend_text("alpine GET", &body);
        }
        fx.teardown().await;
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod db_cov_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    // Exercises the DB-query happy paths so the sweep's db_err/db_status
    // call-site lines are covered by cargo llvm-cov --lib (#2083).
    #[tokio::test]
    async fn test_alpine_db_query_paths_smoke() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        let k = fx.repo_key.clone();
        let uris: Vec<String> = vec![
            format!("/{k}/main/repo/x86_64/APKINDEX.tar.gz"),
            format!("/{k}/main/repo/x86_64/pkg-1.0.0.apk"),
            format!("/{k}/main/keys/artifact-keeper.rsa.pub"),
        ];
        for uri in uris {
            let app = fx.router_with_auth(super::router());
            let _ = tdh::send(app, tdh::get(uri)).await;
        }
        fx.teardown().await;
    }

    /// Upload a real `.apk` and read back the generated index.
    async fn publish_marker_and_fetch_index(fx: &tdh::Fixture) -> String {
        let k = fx.repo_key.clone();
        let app = fx.router_with_auth(super::router());
        let (status, _) = tdh::send(
            app,
            tdh::put(
                format!("/{k}/v3.21/main/aarch64/dtf-marker-1.0-r0.apk"),
                bytes::Bytes::from_static(super::MARKER_APK),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED);
        fetch_index(fx).await
    }

    /// GET the APKINDEX and return the decompressed `APKINDEX` member.
    async fn fetch_index(fx: &tdh::Fixture) -> String {
        fetch_index_at(fx, "v3.21/main/aarch64").await
    }

    /// [`fetch_index`] for the `{branch}/{repository}/{arch}` directory `dir`.
    async fn fetch_index_at(fx: &tdh::Fixture, dir: &str) -> String {
        let k = fx.repo_key.clone();
        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(app, tdh::get(format!("/{k}/{dir}/APKINDEX.tar.gz"))).await;
        assert_eq!(status, axum::http::StatusCode::OK);

        // Multi-member: a signed index leads with the signature stream.
        let gz = flate2::read::MultiGzDecoder::new(&body[..]);
        let mut archive = tar::Archive::new(gz);
        for entry in archive.entries().expect("tar entries") {
            let mut entry = entry.expect("tar entry");
            if entry.path().expect("path").ends_with("APKINDEX") {
                // The entry apk-tools reads must be a regular file.
                assert_eq!(entry.header().entry_type(), tar::EntryType::Regular);
                let mut text = String::new();
                std::io::Read::read_to_string(&mut entry, &mut text).expect("read APKINDEX");
                return text;
            }
        }
        panic!("APKINDEX entry missing from the served tarball");
    }

    /// Publishing a real `.apk` must produce the index apk-tools expects: a `C:`
    /// matching what `apk index` computes for the same bytes and a real `I:`.
    #[tokio::test]
    async fn test_publish_apk_indexes_with_apk_tools_checksum() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        let text = publish_marker_and_fetch_index(&fx).await;

        assert!(
            text.contains(&format!("C:{}\n", super::MARKER_APK_APK_TOOLS_CHECKSUM)),
            "index does not carry the apk-tools checksum: {}",
            text
        );
        assert!(
            text.contains(&format!("I:{}\n", super::MARKER_APK_INSTALLED_SIZE)),
            "index does not carry the installed size: {}",
            text
        );
        assert!(text.contains("P:dtf-marker\n"));
        assert!(!text.contains("I:0\n"));
        fx.teardown().await;
    }

    /// Give `repo_id` an active RSA key that signs its metadata.
    pub(super) async fn attach_rsa_signing_key(
        pool: &sqlx::PgPool,
        state: &crate::api::SharedState,
        repo_id: uuid::Uuid,
    ) {
        use crate::services::signing_service::{CreateKeyRequest, SigningService};
        let svc = SigningService::new(pool.clone(), &state.config.jwt_secret);
        let key = svc
            .create_key(CreateKeyRequest {
                repository_id: Some(repo_id),
                name: format!("apk-sign-{repo_id}"),
                key_type: "rsa".to_string(),
                algorithm: "rsa2048".to_string(),
                uid_name: None,
                uid_email: None,
                created_by: None,
            })
            .await
            .expect("create signing key");
        svc.update_signing_config(repo_id, Some(key.id), true, false, false)
            .await
            .expect("attach signing key");
    }

    /// Check a served `APKINDEX.tar.gz` the way apk-tools does: the leading
    /// gzip stream holds one `.SIGN.RSA256.<key file>` entry whose signature
    /// verifies with SHA-256 over every byte after that stream, against the
    /// PEM the repository advertises.
    pub(super) fn assert_rsa256_index_signature(body: &[u8], public_pem: &str) {
        use rsa::pkcs8::DecodePublicKey;
        use rsa::signature::Verifier;

        let mut rest: &[u8] = body;
        let mut decoder = flate2::bufread::GzDecoder::new(&mut rest);
        let mut sig_tar = Vec::new();
        std::io::Read::read_to_end(&mut decoder, &mut sig_tar).expect("inflate signature stream");
        drop(decoder);
        let signed_bytes = rest;

        let mut archive = tar::Archive::new(&sig_tar[..]);
        let mut entry = archive
            .entries()
            .expect("tar entries")
            .next()
            .expect("signature entry")
            .expect("tar entry");
        assert_eq!(
            entry.path().expect("path").to_string_lossy(),
            ".SIGN.RSA256.artifact-keeper.rsa.pub",
            "apk must be told to verify with SHA-256"
        );
        let mut signature = Vec::new();
        std::io::Read::read_to_end(&mut entry, &mut signature).expect("read signature");
        let signature = rsa::pkcs1v15::Signature::try_from(signature.as_slice()).expect("sig");

        let public = rsa::RsaPublicKey::from_public_key_pem(public_pem).expect("served key");
        rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(public.clone())
            .verify(signed_bytes, &signature)
            .expect("SHA-256 signature over the index segment");
        assert!(
            rsa::pkcs1v15::VerifyingKey::<sha1::Sha1>::new(public)
                .verify(signed_bytes, &signature)
                .is_err(),
            "the index must not carry a SHA-1 signature"
        );
    }

    /// A hosted repository with a signing key serves an index apk verifies
    /// with SHA-256 against the key it advertises (#6813)
    #[tokio::test]
    async fn test_hosted_index_is_signed_with_rsa_sha256_6813() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        attach_rsa_signing_key(&fx.pool, &fx.state, fx.repo_id).await;
        let text = publish_marker_and_fetch_index(&fx).await;
        assert!(text.contains("P:dtf-marker\n"), "{text}");

        let k = fx.repo_key.clone();
        let (status, body) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::get(format!("/{k}/v3.21/main/aarch64/APKINDEX.tar.gz")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        let (status, pem) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::get(format!("/{k}/v3.21/keys/artifact-keeper.rsa.pub")),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert_rsa256_index_signature(&body, std::str::from_utf8(&pem).expect("utf-8 pem"));
        fx.teardown().await;
    }

    // -----------------------------------------------------------------------
    // Advertised-location conformance (#2657 class)
    //
    // apk-tools does not read a download URL out of the APKINDEX: it downloads
    // `{P}-{V}.apk` from the SAME arch directory the index was fetched from.
    // The `build_alpine_artifact_path` unit tests prove that path is a string;
    // only reconstructing the filename from the `P:`/`V:` the REAL index
    // advertises and fetching it against the download route proves an `apk add`
    // of an indexed package resolves. A `P:`/`V:` pair whose `{P}-{V}.apk` the
    // download route 404s passes every builder test yet breaks `apk add`.
    // -----------------------------------------------------------------------

    /// Read the first value of a single-letter APKINDEX field (`P:`, `V:`).
    fn apkindex_field(text: &str, key: char) -> String {
        let prefix = format!("{key}:");
        text.lines()
            .find_map(|l| l.strip_prefix(&prefix))
            .unwrap_or_default()
            .to_string()
    }

    #[tokio::test]
    async fn test_indexed_package_apk_resolves_against_download_route() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        let text = publish_marker_and_fetch_index(&fx).await;

        // Reconstruct the download filename exactly as apk-tools does from the
        // `P:`/`V:` the index advertises: `{name}-{version}.apk`, fetched from
        // the same `{branch}/{repository}/{arch}` directory as APKINDEX.tar.gz.
        let name = apkindex_field(&text, 'P');
        let version = apkindex_field(&text, 'V');
        assert_eq!(name, "dtf-marker", "index must advertise P:");
        assert!(!version.is_empty(), "index must advertise V:");
        let advertised_filename = format!("{name}-{version}.apk");

        let k = fx.repo_key.clone();
        let app = fx.router_with_auth(super::router());
        let (status, body) = tdh::send(
            app,
            tdh::get(format!("/{k}/v3.21/main/aarch64/{advertised_filename}")),
        )
        .await;

        fx.teardown().await;

        assert_eq!(
            status,
            axum::http::StatusCode::OK,
            "the package the index advertises ({advertised_filename}) must resolve, not 404"
        );
        assert_eq!(
            &body[..],
            super::MARKER_APK,
            "the advertised .apk must serve the published package bytes"
        );
    }

    /// A ranged GET of a hosted package answers `206` with exactly the window
    /// asked for (#5478): an apk client that fetches the sections as spans
    /// checksums each one, so a whole-file `200` fails every span.
    #[tokio::test]
    async fn test_hosted_apk_download_honours_range() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        let text = publish_marker_and_fetch_index(&fx).await;
        let filename = format!(
            "{}-{}.apk",
            apkindex_field(&text, 'P'),
            apkindex_field(&text, 'V')
        );
        let k = fx.repo_key.clone();
        let mut req = tdh::get(format!("/{k}/v3.21/main/aarch64/{filename}"));
        req.headers_mut().insert(
            axum::http::header::RANGE,
            axum::http::HeaderValue::from_static("bytes=0-9"),
        );
        let (status, body, headers) =
            tdh::send_with_headers(fx.router_with_auth(super::router()), req).await;

        fx.teardown().await;

        assert_eq!(status, axum::http::StatusCode::PARTIAL_CONTENT);
        assert_eq!(&body[..], &super::MARKER_APK[..10]);
        assert_eq!(
            headers[axum::http::header::CONTENT_RANGE],
            format!("bytes 0-9/{}", super::MARKER_APK.len()).as_str()
        );
    }

    /// A package stored before the apk checksum was recorded is backfilled from
    /// the stored bytes on the next index request, instead of dropping out of it.
    #[tokio::test]
    async fn test_index_backfills_apk_checksum_for_legacy_artifact() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        publish_marker_and_fetch_index(&fx).await;

        // Rewind the artifact to how an older backend would have stored it.
        sqlx::query(
            "UPDATE artifact_metadata SET metadata = metadata - 'apk_checksum' - 'installed_size' \
             WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = $1)",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("strip apk metadata");

        let text = fetch_index(&fx).await;
        assert!(
            text.contains(&format!("C:{}\n", super::MARKER_APK_APK_TOOLS_CHECKSUM)),
            "legacy artifact was not backfilled: {}",
            text
        );
        assert!(text.contains(&format!("I:{}\n", super::MARKER_APK_INSTALLED_SIZE)));

        // The backfill is persisted, so it is a one-off per artifact.
        let stored: Option<String> = sqlx::query_scalar(
            "SELECT metadata->>'apk_checksum' FROM artifact_metadata \
             WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = $1)",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("read back metadata");
        assert_eq!(
            stored.as_deref(),
            Some(super::MARKER_APK_APK_TOOLS_CHECKSUM)
        );
        fx.teardown().await;
    }

    /// Path to the stored bytes of the fixture repo's single artifact.
    async fn stored_package_path(fx: &tdh::Fixture) -> std::path::PathBuf {
        let key: String = sqlx::query_scalar(
            "SELECT storage_key FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("read storage key");
        fx.storage_dir.join(key)
    }

    /// Read back the recorded parse-failure marker, if any.
    async fn parse_failed_marker(fx: &tdh::Fixture) -> Option<i64> {
        sqlx::query_scalar::<_, Option<i64>>(sqlx::AssertSqlSafe(&*format!(
            "SELECT (metadata->>'{}')::bigint FROM artifact_metadata \
             WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = $1)",
            super::APK_PARSE_FAILED_FIELD
        )))
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("read parse-failure marker")
    }

    /// Strip the index metadata recorded at upload, leaving the artifact in the
    /// state the backfill exists to resolve.
    async fn rewind_to_unindexed(fx: &tdh::Fixture) {
        sqlx::query(
            "UPDATE artifact_metadata SET metadata = metadata - 'apk_checksum' - 'installed_size' \
             WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = $1)",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("strip apk metadata");
    }

    /// An artifact this parser cannot read is read *once*, not on every index
    /// request forever.
    ///
    /// `APKINDEX.tar.gz` is anonymous on public repositories, so a package that
    /// stayed unmarked would let one junk upload turn every later `apk update`
    /// into another full read of it.
    ///
    /// The re-read is observed rather than counted: after the first request the
    /// stored bytes are replaced with a package that *does* parse. A backfill
    /// that re-read the artifact would index it; one that honours the recorded
    /// verdict leaves it out.
    #[tokio::test]
    async fn test_unparsable_package_is_read_once_and_not_reread() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        let k = fx.repo_key.clone();

        // Upload something that is not a readable apk package. The upload is
        // accepted (uploads are not gated on parsing) but cannot be indexed.
        let (status, _) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::put(
                format!("/{k}/v3.21/main/aarch64/junk-1.0-r0.apk"),
                bytes::Bytes::from_static(&[0u8; 4096]),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED);

        assert_eq!(
            parse_failed_marker(&fx).await,
            None,
            "nothing has read the package yet"
        );

        // First index request: reads the bytes, fails to parse them, records it.
        let text = fetch_index(&fx).await;
        assert_eq!(text, "", "unparsable package must not reach the index");
        assert_eq!(
            parse_failed_marker(&fx).await,
            Some(super::APK_PARSER_VERSION),
            "the parse failure was not recorded, so the bytes would be re-read forever"
        );

        // Swap in bytes that parse. Only a re-read could notice.
        tokio::fs::write(stored_package_path(&fx).await, super::MARKER_APK)
            .await
            .expect("replace stored bytes");

        let text = fetch_index(&fx).await;
        assert!(
            !text.contains(&format!("C:{}", super::MARKER_APK_APK_TOOLS_CHECKSUM)),
            "the package was re-read and re-parsed on a later index request: {}",
            text
        );
        assert_eq!(text, "");

        fx.teardown().await;
    }

    /// A storage failure must not be mistaken for a verdict on the package: a
    /// transient blip that marked the artifact would de-index a perfectly good
    /// package permanently.
    #[tokio::test]
    async fn test_transient_storage_failure_does_not_permanently_mark_package() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        publish_marker_and_fetch_index(&fx).await;
        rewind_to_unindexed(&fx).await;

        // Make the stored bytes unreadable, the way a storage outage would.
        let path = stored_package_path(&fx).await;
        let saved = tokio::fs::read(&path).await.expect("read stored bytes");
        tokio::fs::remove_file(&path).await.expect("remove bytes");

        let text = fetch_index(&fx).await;
        assert_eq!(text, "", "package cannot be indexed while storage is down");
        assert_eq!(
            parse_failed_marker(&fx).await,
            None,
            "a storage failure was recorded as an unreadable package, permanently de-indexing it"
        );

        // Storage comes back: the package indexes normally, no operator action.
        tokio::fs::write(&path, &saved)
            .await
            .expect("restore bytes");

        let text = fetch_index(&fx).await;
        assert!(
            text.contains(&format!("C:{}\n", super::MARKER_APK_APK_TOOLS_CHECKSUM)),
            "package did not recover after the storage failure cleared: {}",
            text
        );

        fx.teardown().await;
    }

    // -----------------------------------------------------------------------
    // #5254: package identity, `k:` / `i:`, and the heal of pre-fix rows
    // -----------------------------------------------------------------------

    const OPENRC_DIR: &str = "v3.24/main/x86_64";

    /// Publish the real nginx-openrc package through the native route.
    async fn publish_openrc(fx: &tdh::Fixture) {
        let (status, body) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::put(
                format!("/{}/{OPENRC_DIR}/nginx-openrc-1.30.6-r0.apk", fx.repo_key),
                bytes::Bytes::from_static(super::OPENRC_APK),
            ),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::CREATED,
            "{}",
            String::from_utf8_lossy(&body)
        );
    }

    /// The fixture repo's single artifact: its `(name, version)` columns and
    /// its metadata.
    async fn stored_row(fx: &tdh::Fixture) -> (String, Option<String>, serde_json::Value) {
        sqlx::query_as(
            "SELECT a.name, a.version, am.metadata FROM artifacts a \
             JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1 AND a.is_deleted = false",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("read artifact row")
    }

    /// Rewind the artifact to what 1.11.x left behind for a package uploaded
    /// through the generic endpoint and then backfilled by an index request:
    /// positional `artifacts.name`/`version` (`v3.24` / `main`) and metadata with
    /// the checksum and descriptive fields but no identity, `k:`, `i:` or
    /// field-set marker.
    async fn rewind_to_pre_fix_generic_row(fx: &tdh::Fixture) {
        sqlx::query(
            "UPDATE artifact_metadata SET metadata = metadata \
               - 'name' - 'version' - 'pkgname' - 'pkgver' \
               - 'provider_priority' - 'install_if' - 'apk_index_fields' \
             WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = $1)",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("strip post-fix metadata");
        sqlx::query(
            "UPDATE artifacts SET name = 'v3.24', version = 'main' WHERE repository_id = $1",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("set positional identity");
    }

    /// A native upload of a package carrying `provider_priority` and
    /// `install_if` is indexed exactly as Alpine's own index lists it, and is
    /// stored under its `.PKGINFO` identity with the current field-set marker.
    #[tokio::test]
    async fn test_native_upload_indexes_upstream_stanza_with_k_and_i() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        publish_openrc(&fx).await;
        let text = fetch_index_at(&fx, OPENRC_DIR).await;
        let (name, version, metadata) = stored_row(&fx).await;
        fx.teardown().await;

        assert_eq!(text, super::OPENRC_APK_UPSTREAM_STANZA);
        assert_eq!(name, "nginx-openrc");
        assert_eq!(version.as_deref(), Some("1.30.6-r0"));
        assert_eq!(metadata["provider_priority"], serde_json::json!(100));
        assert_eq!(
            metadata[super::APK_INDEX_FIELDS_FIELD],
            serde_json::json!(super::APK_INDEX_FIELDS_VERSION)
        );
    }

    /// The heal: a row a pre-fix backend indexed (positional columns, no
    /// identity / `k:` / `i:` in its metadata) is re-read on the next index
    /// request, listed under its real identity with `k:` and `i:`, and its
    /// columns are corrected — persisted, so it happens once.
    ///
    /// The "once" is observed rather than counted, as in
    /// `test_unparsable_package_is_read_once_and_not_reread`: after the heal the
    /// stored bytes are replaced with junk. A backfill that re-read the healed
    /// row would now mark it unreadable; one that honours the marker leaves the
    /// healed entry exactly as it was.
    #[tokio::test]
    async fn test_index_heals_pre_fix_generic_row_once() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        publish_openrc(&fx).await;
        rewind_to_pre_fix_generic_row(&fx).await;

        let (name, _, metadata) = stored_row(&fx).await;
        assert_eq!(name, "v3.24", "rewind did not take");
        assert!(metadata.get("apk_checksum").is_some());

        let healed = fetch_index_at(&fx, OPENRC_DIR).await;
        let (name, version, metadata) = stored_row(&fx).await;

        tokio::fs::write(stored_package_path(&fx).await, [0u8; 4096])
            .await
            .expect("replace stored bytes");
        let again = fetch_index_at(&fx, OPENRC_DIR).await;
        let (_, _, metadata_after) = stored_row(&fx).await;
        fx.teardown().await;

        assert_eq!(healed, super::OPENRC_APK_UPSTREAM_STANZA);
        assert_eq!(name, "nginx-openrc", "artifacts.name was not corrected");
        assert_eq!(version.as_deref(), Some("1.30.6-r0"));
        assert_eq!(
            metadata[super::APK_INDEX_FIELDS_FIELD],
            serde_json::json!(super::APK_INDEX_FIELDS_VERSION),
            "the heal was not persisted, so it would re-read every request"
        );
        assert_eq!(again, healed, "a healed row must not be re-read");
        assert_eq!(metadata_after.get(super::APK_PARSE_FAILED_FIELD), None);
    }

    /// A pre-fix row whose re-read finds bytes it cannot parse records the
    /// failure (ending the re-reads) and keeps its existing index entry rather
    /// than dropping out of the index.
    #[tokio::test]
    async fn test_failed_heal_keeps_the_existing_entry_and_stops_rereading() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        publish_openrc(&fx).await;
        rewind_to_pre_fix_generic_row(&fx).await;
        tokio::fs::write(stored_package_path(&fx).await, [0u8; 4096])
            .await
            .expect("replace stored bytes");

        let text = fetch_index_at(&fx, OPENRC_DIR).await;
        let (name, _, metadata) = stored_row(&fx).await;
        fx.teardown().await;

        assert!(
            text.contains("C:Q1QrCyqojt0au6v6PHGtFNlfrw+pA=\nP:nginx-openrc\n"),
            "the pre-fix entry must stay listed (identity from its file name): {text}"
        );
        assert_eq!(
            metadata[super::APK_PARSE_FAILED_FIELD],
            serde_json::json!(super::APK_PARSER_VERSION)
        );
        assert_eq!(
            name, "v3.24",
            "columns are only corrected from a parsed package"
        );
    }

    /// An upload whose percent-decoded filename carries a newline is rejected,
    /// so it can never reach the index generator. Without the charset gate the
    /// name lands in `P:` and forges an entry for another package.
    #[tokio::test]
    async fn test_upload_rejects_apkindex_field_injection_in_filename() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        let k = fx.repo_key.clone();

        // Decodes to: evil\nC:Q1<forged>\nP:openssl-1.0-r0.apk
        let injected = "evil%0AC%3AQ1AAAAAAAAAAAAAAAAAAAAAAAAAAA%3D%0AP%3Aopenssl-1.0-r0.apk";
        let (status, _) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::put(
                format!("/{k}/v3.21/main/aarch64/{injected}"),
                bytes::Bytes::from_static(super::MARKER_APK),
            ),
        )
        .await;
        assert_eq!(
            status,
            axum::http::StatusCode::BAD_REQUEST,
            "an APKINDEX-injecting filename was accepted"
        );

        let text = fetch_index(&fx).await;
        assert!(
            !text.contains("openssl"),
            "injected package name reached the index: {}",
            text
        );

        fx.teardown().await;
    }

    /// #5188: re-uploading an occupied .apk path is a 409 by default, and once
    /// the repository is mutable the re-upload replaces the stored package
    /// under a new artifact id, so exactly one live row remains and the old
    /// object is handed to storage GC.
    #[tokio::test]
    async fn test_apk_reupload_conflicts_unless_repo_allows_overwrite() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        let k = fx.repo_key.clone();
        let path = format!("/{k}/v3.21/main/aarch64/dtf-marker-1.0-r0.apk");
        let put = |bytes: &'static [u8]| {
            tdh::send(
                fx.router_with_auth(super::router()),
                tdh::put(path.clone(), bytes::Bytes::from_static(bytes)),
            )
        };

        // Non-parsing bytes are still stored (uploads are not gated on parsing);
        // using them first lets the replacement be observed as a byte change.
        let (first, _) = put(&[0u8; 4096]).await;
        assert_eq!(first, axum::http::StatusCode::CREATED);
        let first_id: uuid::Uuid = sqlx::query_scalar(
            "SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("first row");

        // Default repository stays write-once.
        let (immutable, _) = put(super::MARKER_APK).await;
        assert_eq!(
            immutable,
            axum::http::StatusCode::CONFLICT,
            "default repo must reject a re-upload to an occupied path"
        );

        // Flip the repo to mutable and re-upload: now it replaces.
        sqlx::query("UPDATE repositories SET immutability = 'mutable' WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set immutability");
        let (mutable, body) = put(super::MARKER_APK).await;
        assert!(
            mutable.is_success(),
            "mutable repo must accept the re-upload: {} {:?}",
            mutable,
            String::from_utf8_lossy(&body[..])
        );

        // Exactly one live row survives, and it is a fresh row (the superseded
        // one was deleted, not left behind to collide on UNIQUE(path)).
        let live: Vec<uuid::Uuid> = sqlx::query_scalar(
            "SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .fetch_all(&fx.pool)
        .await
        .expect("live rows");
        assert_eq!(live.len(), 1, "a mutable overwrite must leave one live row");
        assert_ne!(
            live[0], first_id,
            "the superseded row must have been removed"
        );

        // The stored bytes are the replacement.
        let stored = tokio::fs::read(stored_package_path(&fx).await)
            .await
            .expect("read stored bytes");
        let journaled: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM oci_gc_candidates WHERE source_repository_id = $1",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("gc candidates");
        let _ = sqlx::query("DELETE FROM oci_gc_candidates WHERE source_repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        fx.teardown().await;
        assert_eq!(
            stored,
            super::MARKER_APK,
            "the stored package must be the replacement, not the original"
        );
        assert_eq!(
            journaled, 1,
            "the replaced object must be handed to storage GC"
        );
    }

    /// #5188: a mutable re-upload that fails (here on the repository quota)
    /// leaves the old package exactly as it was: same row id, same bytes, and
    /// the scan result recorded for it. The live row is only retired inside
    /// the publish transaction, and the replacement never writes the key the
    /// live row serves.
    #[tokio::test]
    async fn test_apk_mutable_reupload_failing_on_quota_keeps_old_package() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        sqlx::query("UPDATE repositories SET immutability = 'mutable' WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set immutability");
        let path = format!("/{}/v3.21/main/aarch64/dtf-marker-1.0-r0.apk", fx.repo_key);
        let put = |bytes: &'static [u8]| {
            tdh::send(
                fx.router_with_auth(super::router()),
                tdh::put(path.clone(), bytes::Bytes::from_static(bytes)),
            )
        };

        let original: &'static [u8] = &[7u8; 64];
        let (first, _) = put(original).await;
        assert_eq!(first, axum::http::StatusCode::CREATED);
        let first_id: uuid::Uuid = sqlx::query_scalar(
            "SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("first row");
        sqlx::query(
            "INSERT INTO scan_results (id, artifact_id, repository_id, scan_type, status, \
             findings_count, started_at, completed_at) \
             VALUES ($1, $2, $3, 'dependency', 'completed', 0, NOW(), NOW())",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(first_id)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("seed scan");

        // Room for the original, not for the replacement.
        sqlx::query("UPDATE repositories SET quota_bytes = 1024 WHERE id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set quota");
        let (replaced, _) = put(&[9u8; 4096]).await;

        let live: Vec<uuid::Uuid> = sqlx::query_scalar(
            "SELECT id FROM artifacts WHERE repository_id = $1 AND is_deleted = false",
        )
        .bind(fx.repo_id)
        .fetch_all(&fx.pool)
        .await
        .expect("live rows");
        let scans: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM scan_results WHERE artifact_id = $1")
                .bind(first_id)
                .fetch_one(&fx.pool)
                .await
                .expect("scans");
        let stored = tokio::fs::read(stored_package_path(&fx).await)
            .await
            .expect("read stored bytes");
        fx.teardown().await;

        assert!(
            replaced.is_client_error(),
            "an over-quota replacement must be refused, got {replaced}"
        );
        assert_eq!(live, vec![first_id], "the old package must survive");
        assert_eq!(scans, 1, "the old package's scan result must survive");
        assert_eq!(stored, original, "the old package's bytes must survive");
    }
}

// ---------------------------------------------------------------------------
// #3659: the native publish path must register the package catalog row.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod catalog_registration_tests {
    use crate::api::handlers::test_db_helpers as tdh;

    /// Publishing an `.apk` must key the catalog on the package's own
    /// `pkgname`/`pkgver`, not the uploaded filename, and carry the `.PKGINFO`
    /// description.
    #[tokio::test]
    async fn apk_publish_registers_catalog_row() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        let (status, _) = tdh::send(
            fx.router_with_auth(super::router()),
            tdh::put(
                format!("/{}/v3.21/main/aarch64/dtf-marker-1.0-r0.apk", fx.repo_key),
                bytes::Bytes::from_static(super::MARKER_APK),
            ),
        )
        .await;
        assert_eq!(status, axum::http::StatusCode::CREATED);

        let row = tdh::catalog_row(&fx.pool, fx.repo_id, "dtf-marker").await;
        fx.teardown().await;

        let row = row.expect("an alpine publish must write a packages row (#3659)");
        assert_eq!(row.version, "1.0-r0");
        assert_eq!(row.versions, vec!["1.0-r0".to_string()]);
    }
}

/// #4113: scan-on-proxy for Alpine packages, Remote and Virtual. The shared
/// archive scenarios, the identity rule and the 400 on an ambiguous segment.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod scan_on_proxy_4113 {
    use super::*;
    use crate::api::handlers::proxy_scan_archive::test_support::{
        apk_with_pkginfos, archive_scan_suite, ArchiveCase, Rig,
    };
    use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;
    use crate::api::handlers::test_db_helpers as tdh;

    /// The pin the gate grades `apk()` as, on the `v3.19` branch.
    fn pin() -> Option<crate::services::scanner_service::ExpectedComponent> {
        crate::services::scanner_service::ExpectedComponent::os_package(
            crate::services::scanner_service::ComponentEcosystem::Alpine,
            "libdtf",
            "1.0-r0",
            crate::services::scanner_service::OsPackageContext {
                release: crate::services::scanner_service::OsRelease::new("alpine", "3.19")?,
                arch: "x86_64".to_string(),
                source: Some("dtf".to_string()),
            },
        )
    }

    const FILE: &str = "libdtf-1.0-r0.apk";
    const DIR: &str = "v3.19/main/x86_64";

    /// A real `.apk` for `FILE`; the random description keeps every
    /// fixture's digest unique.
    fn apk() -> Vec<u8> {
        apk_with_pkginfos(&[&format!(
            "pkgname = libdtf\npkgver = 1.0-r0\npkgdesc = {}\narch = x86_64\norigin = dtf\n",
            uuid::Uuid::new_v4()
        )])
    }

    fn case(_mock: &str) -> ArchiveCase {
        let path = format!("{DIR}/{FILE}");
        ArchiveCase {
            format: "alpine",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/{DIR}/{FILE}")),
            package_path: format!("/{path}"),
            extra: Vec::new(),
            body: apk(),
            recorded_path: path,
            file: FILE.to_string(),
            pin: pin(),
        }
    }

    archive_scan_suite!(case);

    /// #5076: a row the scanning Remote holds itself is served through the
    /// gate, as the proxied file is. Fails on `main`: the row streamed
    /// ungated (200, no `X-AK-Scan`) under every policy.
    #[tokio::test]
    async fn a_stored_row_of_a_scanning_remote_is_gated_5076() {
        crate::api::handlers::proxy_scan_archive::test_support::stored_row_is_gated(
            case,
            crate::api::handlers::proxy_scan_archive::test_support::StoredRowSeed {
                path: format!("{DIR}/{FILE}"),
                name: "libdtf".to_string(),
                version: "1.0-r0".to_string(),
            },
        )
        .await;
    }

    /// #4365 item 3: an ambiguous segment on a proxying repository is a 400
    /// before anything is fetched.
    #[tokio::test]
    async fn an_ambiguous_segment_is_refused() {
        let Some(rig) = Rig::new(case, Some("fail_closed")).await else {
            return;
        };
        for key in [rig.fx.repo_key.clone(), rig.virtual_key.clone()] {
            for uri in [
                format!("/{key}/{DIR}/libdtf-1.0-r0%3F.apk"),
                format!("/{key}/v3.19%23/main/x86_64/{FILE}"),
                format!("/{key}/v3.19/main%3B/x86_64/{FILE}"),
                // Encoded twice: the upstream would decode what is left.
                format!("/{key}/{DIR}/{}", FILE.replace(".apk", "%252eapk")),
            ] {
                let (status, _, _) = tdh::send_with_headers(
                    tdh::router_anon(super::router(), rig.state.clone()),
                    tdh::get(uri.clone()),
                )
                .await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}");
            }
        }
        assert_eq!(
            rig.package_fetches().await,
            0,
            "nothing reached the upstream"
        );
        rig.teardown().await;
    }

    /// A Remote's own `artifacts` row whose blob is unreadable falls through
    /// to a re-fetch from upstream; that re-fetch goes through the gate, so
    /// under `fail_closed` with no verdict it is 423, never the bytes.
    #[tokio::test]
    async fn a_refetch_for_an_unreadable_cached_row_is_gated() {
        let Some(rig) = Rig::new(case, Some("fail_closed")).await else {
            return;
        };
        sqlx::query(
            "INSERT INTO artifacts ( \
                 repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, uploaded_by \
             ) VALUES ($1, $2, 'libdtf', '1.0-r0', 4, $3, $4, $5, $6)",
        )
        .bind(rig.fx.repo_id)
        .bind(format!("{DIR}/{FILE}"))
        .bind("0".repeat(64))
        .bind(APK_CONTENT_TYPE)
        .bind(format!("missing/{}", uuid::Uuid::new_v4()))
        .bind(rig.fx.user_id)
        .execute(&rig.fx.pool)
        .await
        .expect("seed a row whose blob is missing");
        let (status, body, _) = rig.pull_remote().await;
        assert_eq!(status, StatusCode::LOCKED, "the re-fetch is gated");
        assert_ne!(&body[..], &rig.case.body[..]);
        let _ = sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(rig.fx.repo_id)
            .execute(&rig.fx.pool)
            .await;
        rig.teardown().await;
    }

    #[test]
    fn an_apk_that_is_the_requested_package_is_pinned_as_it() {
        let release = crate::services::scanner_service::OsRelease::new("alpine", "3.19");
        let ArchiveIdentity::Pinned(pin) =
            apk_identity(FILE, "x86_64", &Bytes::from(apk()), release.clone())
        else {
            panic!("an .apk whose .PKGINFO agrees is pinned");
        };
        assert_eq!(
            (pin.name.as_str(), pin.version.as_str()),
            ("libdtf", "1.0-r0")
        );
        let os = pin.os.expect("an OS pin");
        assert_eq!(os.release.label(), "alpine:3.19");
        assert_eq!(os.source.as_deref(), Some("dtf"));
        // A noarch package is served under every architecture directory.
        let noarch = Bytes::from(apk_with_pkginfos(&[
            "pkgname = libdtf\npkgver = 1.0-r0\narch = noarch\n",
        ]));
        assert!(matches!(
            apk_identity(FILE, "aarch64", &noarch, release),
            ArchiveIdentity::Pinned(_)
        ));
    }

    #[test]
    fn an_apk_that_is_not_the_requested_package_is_unestablished() {
        let release = crate::services::scanner_service::OsRelease::new("alpine", "3.19");
        let bytes = Bytes::from(apk());
        for (file, arch) in [
            ("other-1.0-r0.apk", "x86_64"),
            ("libdtf-1.0-r1.apk", "x86_64"),
            (FILE, "aarch64"),
        ] {
            assert!(
                matches!(
                    apk_identity(file, arch, &bytes, release.clone()),
                    ArchiveIdentity::Disagrees(_)
                ),
                "{file} {arch}"
            );
        }
        // A branch that names no release: not graded as anything.
        assert!(matches!(
            apk_identity(FILE, "x86_64", &bytes, None),
            ArchiveIdentity::Unreadable(_)
        ));
        assert!(matches!(
            apk_identity(FILE, "x86_64", &Bytes::from_static(b"not an apk"), release),
            ArchiveIdentity::Unreadable(_)
        ));
    }
}

/// #4365 item 1: Alpine decides by route (every file on the package route
/// is a `.apk`); the cache key is the streaming arm's upstream path.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn the_serve_key_is_the_streaming_cache_path() {
        for path in [
            "v3.19/main/x86_64/busybox-1.36.1-r15.apk",
            "edge/community/aarch64/py3-dtf-1.0-r0.apk",
        ] {
            let key = apk_serve_key(path);
            assert!(key.scannable, "{path}");
            assert_eq!(key.cache_key, path);
        }
    }
}

/// A ranged `.apk` GET on a cold Remote cache fills the cache (#5509).
///
/// Served over a real socket, because the bug lives in hyper: it stops
/// polling a body once `Content-Length` bytes are out, so a client window
/// ending before EOF used to drop the tee into the proxy cache mid-object.
/// An in-process `oneshot` reads the body to its end and cannot see that.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
// Test reads of small, bounded bodies (#1608 exempts test scaffolding).
#[allow(clippy::disallowed_methods)]
mod ranged_cold_fill_5509 {
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::{header, StatusCode};

    const PATH: &str = "v3.21/main/x86_64/pkg-1.0-r0.apk";
    const ETAG: &str = "\"apk-v1\"";

    /// Several tee chunks long, so the first window ends well before EOF.
    fn payload() -> Vec<u8> {
        (0..300 * 1024u32).map(|i| (i % 251) as u8).collect()
    }

    async fn serve(app: axum::Router) -> (String, tokio::sync::oneshot::Sender<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
        });
        (base, stop)
    }

    #[tokio::test]
    async fn a_cold_ranged_get_fills_the_cache_5509() {
        let Some(fx) = tdh::Fixture::setup("remote", "alpine").await else {
            return;
        };
        tdh::publish_repo(&fx.pool, fx.repo_id).await;
        let data = payload();
        let total = data.len();
        let upstream = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("GET"))
            .and(wiremock::matchers::path(format!("/{PATH}")))
            .respond_with(
                wiremock::ResponseTemplate::new(200)
                    .insert_header("etag", ETAG)
                    .set_body_bytes(data.clone()),
            )
            .expect(1)
            .mount(&upstream)
            .await;
        let (state, cache) = tdh::rewire_remote_proxy(&fx, &upstream.uri()).await;
        let (base, stop) = serve(tdh::router_anon(super::router(), state)).await;
        let url = format!("{base}/{}/{PATH}", fx.repo_key);
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let get = |headers: &[(header::HeaderName, &str)]| {
            let mut req = client.get(&url);
            for (name, value) in headers {
                req = req.header(name.clone(), *value);
            }
            req
        };

        // Cold: the first span only, as rules_apko asks for the signature.
        let cold = get(&[(header::RANGE, "bytes=0-99")]).send().await.unwrap();
        assert_eq!(cold.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            cold.headers()[header::CONTENT_RANGE],
            format!("bytes 0-99/{total}").as_str()
        );
        assert_eq!(&cold.bytes().await.unwrap()[..], &data[..100]);

        // The fill outlives the client's window and commits the whole object.
        tdh::wait_for_cache_commit(cache.path(), total as u64).await;

        let warm = get(&[(header::RANGE, "bytes=100-199")])
            .send()
            .await
            .unwrap();
        assert_eq!(warm.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            warm.headers()[header::CONTENT_RANGE],
            format!("bytes 100-199/{total}").as_str()
        );
        assert_eq!(&warm.bytes().await.unwrap()[..], &data[100..200]);

        let whole = get(&[]).send().await.unwrap();
        assert_eq!(whole.status(), StatusCode::OK);
        assert_eq!(whole.headers()[header::ACCEPT_RANGES], "bytes");
        assert_eq!(&whole.bytes().await.unwrap()[..], &data[..]);

        // `If-Range`: the current ETag keeps the range, a stale one gets all.
        let current = get(&[(header::RANGE, "bytes=0-9"), (header::IF_RANGE, ETAG)])
            .send()
            .await
            .unwrap();
        assert_eq!(current.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(&current.bytes().await.unwrap()[..], &data[..10]);
        let stale = get(&[(header::RANGE, "bytes=0-9"), (header::IF_RANGE, "\"old\"")])
            .send()
            .await
            .unwrap();
        assert_eq!(stale.status(), StatusCode::OK);
        assert_eq!(&stale.bytes().await.unwrap()[..], &data[..]);

        // HEAD ignores `Range`: a 200 describing the whole file, no body.
        let head = client
            .head(&url)
            .header(header::RANGE, "bytes=0-99")
            .send()
            .await
            .unwrap();
        assert_eq!(head.status(), StatusCode::OK);
        assert_eq!(
            head.headers()[header::CONTENT_LENGTH],
            total.to_string().as_str()
        );
        assert!(head.headers().get(header::CONTENT_RANGE).is_none());
        assert!(head.bytes().await.unwrap().is_empty());

        // Past the end is a 416 naming the length.
        let past_end = format!("bytes={total}-");
        let past = get(&[(header::RANGE, past_end.as_str())])
            .send()
            .await
            .unwrap();
        assert_eq!(past.status(), StatusCode::RANGE_NOT_SATISFIABLE);
        assert_eq!(
            past.headers()[header::CONTENT_RANGE],
            format!("bytes */{total}").as_str()
        );

        let requests = upstream.received_requests().await.unwrap_or_default();
        let _ = stop.send(());
        fx.teardown().await;
        assert_eq!(requests.len(), 1, "every serve after the cold one is a hit");
        assert!(
            requests.iter().all(|r| !r.headers.contains_key("range")),
            "Range must not reach the upstream, so the cache fills whole"
        );
    }
}

/// #5622: the APKINDEX of a Virtual merges its hosted (Local/Staging)
/// members' packages with its Remote members' upstream entries, and a member
/// outage never reads as an empty `200` index.
#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
// Test reads of small, bounded bodies (#1608 exempts test scaffolding).
#[allow(clippy::disallowed_methods)]
mod virtual_apkindex_5622 {
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::{header, StatusCode};
    use wiremock::matchers::path_regex;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const DIR: &str = "v3.21/main/aarch64";

    /// An upstream `APKINDEX.tar.gz` listing one package, `upstream-pkg`.
    fn upstream_index() -> Vec<u8> {
        let text = "C:Q1upstreamchecksumAAAAAAAAAAAAAAAA=\nP:upstream-pkg\nV:2.0-r0\n\
                    A:aarch64\nS:100\nI:200\nT:upstream package\nU:\nL:MIT\n\n";
        super::build_apkindex_segment(text, 0).expect("build upstream index")
    }

    /// The `APKINDEX` text of a served `APKINDEX.tar.gz`.
    fn index_text(body: &[u8]) -> String {
        let gz = flate2::read::MultiGzDecoder::new(body);
        let mut archive = tar::Archive::new(gz);
        for entry in archive.entries().expect("tar entries") {
            let mut entry = entry.expect("tar entry");
            if entry.path().expect("path").ends_with("APKINDEX") {
                let mut text = String::new();
                std::io::Read::read_to_string(&mut entry, &mut text).expect("read APKINDEX");
                return text;
            }
        }
        panic!("APKINDEX entry missing from the served tarball");
    }

    /// One member of the rig's public Virtual, in priority order: a hosted
    /// repository (holding the marker package or empty) or a Remote pointing
    /// at an upstream URL.
    enum Member {
        Hosted { with_package: bool },
        Remote(String),
    }

    struct Rig {
        fx: tdh::Fixture,
        state: crate::api::SharedState,
        virtual_key: String,
        repos: Vec<(uuid::Uuid, std::path::PathBuf)>,
        scratch: std::path::PathBuf,
    }

    impl Rig {
        async fn new(members: &[Member]) -> Option<Self> {
            let fx = tdh::Fixture::setup("local", "alpine").await?;
            let pool = fx.pool.clone();
            let (virtual_id, virtual_key, dir_v) =
                tdh::create_repo(&pool, "virtual", "alpine").await;
            tdh::publish_repo(&pool, virtual_id).await;
            let mut repos = vec![(virtual_id, dir_v)];
            let scratch = std::env::temp_dir().join(format!("apk5622-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&scratch).expect("create scratch dir");
            let proxy = tdh::build_proxy_service_with_fs(pool.clone(), scratch.to_str().unwrap());
            let state = tdh::build_state_with_proxy(pool.clone(), scratch.to_str().unwrap(), proxy);
            let mut fixture_linked = false;
            for (priority, member) in members.iter().enumerate() {
                let id = match member {
                    // The first hosted member is the fixture's own repository,
                    // so the fixture user can upload to it.
                    Member::Hosted { with_package } if !fixture_linked => {
                        fixture_linked = true;
                        if *with_package {
                            let (status, _) = tdh::send(
                                fx.router_with_auth(super::router()),
                                tdh::put(
                                    format!("/{}/{DIR}/dtf-marker-1.0-r0.apk", fx.repo_key),
                                    bytes::Bytes::from_static(super::MARKER_APK),
                                ),
                            )
                            .await;
                            assert_eq!(status, StatusCode::CREATED, "seed hosted package");
                        }
                        fx.repo_id
                    }
                    Member::Hosted { .. } => panic!("one hosted member per rig"),
                    Member::Remote(upstream) => {
                        let (id, _, dir) = tdh::create_repo(&pool, "remote", "alpine").await;
                        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
                            .bind(upstream)
                            .bind(id)
                            .execute(&pool)
                            .await
                            .expect("point remote upstream at mock");
                        repos.push((id, dir));
                        id
                    }
                };
                tdh::publish_repo(&pool, id).await;
                tdh::link_virtual_member(&pool, virtual_id, id, priority as i32).await;
            }
            Some(Self {
                fx,
                state,
                virtual_key,
                repos,
                scratch,
            })
        }

        async fn get_index(&self) -> (StatusCode, bytes::Bytes, axum::http::HeaderMap) {
            tdh::send_with_headers(
                tdh::router_anon(super::router(), self.state.clone()),
                tdh::get(format!("/{}/{DIR}/APKINDEX.tar.gz", self.virtual_key)),
            )
            .await
        }

        async fn teardown(self) {
            for (id, dir) in &self.repos {
                tdh::cleanup_member_repo(&self.fx.pool, *id, dir).await;
            }
            let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE member_repo_id = $1")
                .bind(self.fx.repo_id)
                .execute(&self.fx.pool)
                .await;
            self.fx.teardown().await;
            let _ = std::fs::remove_dir_all(&self.scratch);
        }
    }

    /// An upstream that serves `upstream_index()` under `/ok/`, a 503 under
    /// `/down/` and a 404 under `/miss/`.
    async fn upstream() -> MockServer {
        let server = MockServer::start().await;
        Mock::given(path_regex("^/ok/.*APKINDEX\\.tar\\.gz$"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(upstream_index()))
            .mount(&server)
            .await;
        Mock::given(path_regex("^/down/"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;
        Mock::given(path_regex("^/miss/"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        server
    }

    /// (a) A hosted member's package is listed in the Virtual's index.
    #[tokio::test]
    async fn test_virtual_apkindex_lists_hosted_member_packages_5622() {
        let Some(rig) = Rig::new(&[Member::Hosted { with_package: true }]).await else {
            return;
        };
        let (status, body, _) = rig.get_index().await;
        rig.teardown().await;
        assert_eq!(status, StatusCode::OK);
        let text = index_text(&body);
        assert!(
            text.contains("P:dtf-marker\n"),
            "the hosted member's package must be indexed: {text:?}"
        );
        assert!(text.contains(&format!("C:{}\n", super::MARKER_APK_APK_TOOLS_CHECKSUM)));
    }

    /// (b) Hosted + Remote: both members' packages are listed, and a Remote
    /// member that is down does not hide the hosted packages.
    #[tokio::test]
    async fn test_virtual_apkindex_merges_hosted_and_remote_members_5622() {
        let server = upstream().await;
        for (remote, upstream_listed) in [("ok", true), ("down", false)] {
            let Some(rig) = Rig::new(&[
                Member::Hosted { with_package: true },
                Member::Remote(format!("{}/{remote}", server.uri())),
            ])
            .await
            else {
                return;
            };
            let (status, body, _) = rig.get_index().await;
            rig.teardown().await;
            assert_eq!(status, StatusCode::OK, "remote {remote}");
            let text = index_text(&body);
            assert!(
                text.contains("P:dtf-marker\n"),
                "remote {remote}: hosted package missing: {text:?}"
            );
            assert_eq!(
                text.contains("P:upstream-pkg\n"),
                upstream_listed,
                "remote {remote}: upstream package: {text:?}"
            );
        }
    }

    /// A Virtual that merges a hosted member re-signs the merged index with
    /// its own key, under `.SIGN.RSA256.` like a hosted repository (#6813)
    #[tokio::test]
    async fn test_virtual_merged_index_is_signed_with_rsa_sha256_6813() {
        let server = upstream().await;
        let Some(rig) = Rig::new(&[
            Member::Hosted { with_package: true },
            Member::Remote(format!("{}/ok", server.uri())),
        ])
        .await
        else {
            return;
        };
        let virtual_id = rig.repos[0].0;
        super::db_cov_tests::attach_rsa_signing_key(&rig.fx.pool, &rig.state, virtual_id).await;
        let (status, body, _) = rig.get_index().await;
        let (key_status, pem, _) = tdh::send_with_headers(
            tdh::router_anon(super::router(), rig.state.clone()),
            tdh::get(format!(
                "/{}/v3.21/keys/artifact-keeper.rsa.pub",
                rig.virtual_key
            )),
        )
        .await;
        rig.teardown().await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(key_status, StatusCode::OK);
        let text = index_text(&body);
        assert!(text.contains("P:dtf-marker\n"), "{text}");
        assert!(text.contains("P:upstream-pkg\n"), "{text}");
        super::db_cov_tests::assert_rsa256_index_signature(
            &body,
            std::str::from_utf8(&pem).expect("utf-8 pem"),
        );
    }

    /// (c) Every member unavailable answers a retryable 503, never a `200`
    /// with an empty index; members that all answer definitively keep the
    /// empty index.
    #[tokio::test]
    async fn test_virtual_apkindex_member_outage_answers_503_not_empty_5622() {
        let server = upstream().await;
        let at = |prefix: &str| Member::Remote(format!("{}/{prefix}", server.uri()));
        // Nothing listens on port 1: a transport failure, not an HTTP answer.
        let refused = || Member::Remote("http://127.0.0.1:1".to_string());
        for (case, members) in [
            ("all remotes down", vec![at("down"), refused()]),
            (
                "empty hosted + remote down",
                vec![
                    Member::Hosted {
                        with_package: false,
                    },
                    at("down"),
                ],
            ),
        ] {
            let Some(rig) = Rig::new(&members).await else {
                return;
            };
            let (status, body, headers) = rig.get_index().await;
            rig.teardown().await;
            assert_eq!(
                status,
                StatusCode::SERVICE_UNAVAILABLE,
                "{case}: {}",
                String::from_utf8_lossy(&body)
            );
            assert!(
                headers.contains_key(header::RETRY_AFTER),
                "{case}: the 503 must carry Retry-After"
            );
        }

        let Some(rig) = Rig::new(&[at("miss"), at("miss")]).await else {
            return;
        };
        let (status, body, _) = rig.get_index().await;
        rig.teardown().await;
        assert_eq!(status, StatusCode::OK, "all members answered 404");
        assert_eq!(index_text(&body), "", "definitive misses: an empty index");
    }
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod age_policy_index_7237_tests {
    use crate::api::handlers::test_db_helpers::{self as tdh, DatedFile};
    use axum::http::StatusCode;

    const HELD: StatusCode = StatusCode::CONFLICT;
    const OK: StatusCode = StatusCode::OK;

    fn file(path: &'static str, body: &[u8], young: bool) -> DatedFile {
        DatedFile {
            path,
            body: body.to_vec(),
            young,
        }
    }

    /// #7237: upstream dates `APKINDEX.tar.gz` at its last sync, so on main
    /// it was held. The young package stays held.
    #[tokio::test]
    async fn age_policy_serves_the_apkindex_and_holds_the_young_package_7237() {
        tdh::assert_age_policy_statuses(
            "alpine",
            super::router,
            vec![
                file("v3.21/main/x86_64/APKINDEX.tar.gz", b"index", true),
                file("v3.21/main/x86_64/old-1.0-r0.apk", b"old apk", false),
                file("v3.21/main/x86_64/young-2.0-r0.apk", b"young apk", true),
            ],
            &[
                ("v3.21/main/x86_64/old-1.0-r0.apk", OK),
                ("v3.21/main/x86_64/young-2.0-r0.apk", HELD),
                ("v3.21/main/x86_64/APKINDEX.tar.gz", OK),
            ],
        )
        .await;
    }
}
