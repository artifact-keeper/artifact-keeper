//! PyPI format handler.
//!
//! Implements PEP 503 Simple Repository API for Python packages.
//! Supports wheel (.whl) and source distribution (.tar.gz) files.

use async_trait::async_trait;
use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Seek};
use tar::Archive;

use crate::error::{AppError, Result};
use crate::formats::FormatHandler;
use crate::models::repository::RepositoryFormat;

/// Upper bound on the bytes read from a wheel `METADATA` / sdist `PKG-INFO`
/// entry (#3107). Those files are a few KiB in practice; capping the read keeps
/// a hostile archive whose metadata entry is a decompression bomb from turning
/// the upload-time consistency check into an unbounded read.
const MAX_PKG_INFO_BYTES: u64 = 4 * 1024 * 1024;

/// Validation message for an sdist whose decoded stream breached the shared
/// ingest budget (#3672). Distinct from a merely corrupt tarball so
/// [`PypiHandler::validate_upload_file`] can refuse to store it while still
/// passing unparseable archives through; mirrors the wording
/// `util::bounded_archive` uses for the same breach.
pub const SDIST_DECOMPRESSION_BUDGET_MSG: &str =
    "Source distribution expands beyond the decompression budget; refusing suspected decompression bomb";

/// Entry-count ceiling for locating a wheel's METADATA (#3886), on upload and
/// for the PEP 658 sidecar.
///
/// The shared ingest entry cap (`MAX_INGEST_ARCHIVE_ENTRIES`, 10,000 by
/// default) is sized for walks that inflate or inspect every entry. Real
/// wheels exceed it: `torch 2.12.0+cpu` ships 12,704 entries. This lookup
/// inflates exactly ONE entry, capped, and matches the rest by their
/// central-directory names, so the count only bounds a name comparison per
/// entry and the parsed directory. The ceiling stays finite so a crafted
/// archive cannot make the parse unbounded (GHSA-3c26-mq3c-g9vc).
pub const MAX_WHEEL_METADATA_LOOKUP_ENTRIES: u64 = 1_000_000;

/// PyPI format handler
pub struct PypiHandler;

/// Whether a wheel member is the distribution's own core metadata:
/// `{name}-{version}.dist-info/METADATA` at the archive ROOT (#3886).
///
/// The previous `contains(".dist-info/") && ends_with("METADATA")` predicate
/// also matched vendored copies nested anywhere in the tree
/// (`pkg/_vendor/foo-1.0.dist-info/METADATA`) and look-alikes such as
/// `.dist-info/licenses/NOT_METADATA`, whichever came first in the archive.
/// The `.dist-info` suffix is compared case-insensitively so a wheel built on
/// a case-folding filesystem still resolves.
///
/// Shared by upload validation ([`PypiHandler::extract_wheel_metadata_reader`])
/// and the PEP 658 `.metadata` sidecar, so the METADATA the name/version
/// binding checks at publish is the one pip is later served.
pub fn is_wheel_core_metadata_entry(name: &str) -> bool {
    let Some((dir, file)) = name.split_once('/') else {
        return false;
    };
    file == "METADATA"
        && dir.len() > ".dist-info".len()
        && dir
            .get(dir.len() - ".dist-info".len()..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".dist-info"))
}

impl PypiHandler {
    pub fn new() -> Self {
        Self
    }

    /// Parse PyPI package path
    /// Formats:
    ///   simple/<package>/                    - Package index
    ///   simple/                              - Root index
    ///   packages/<package>/<version>/<filename> - Package file
    ///   <package>/<filename>                 - Direct package file
    pub fn parse_path(path: &str) -> Result<PypiPackageInfo> {
        let path = path.trim_start_matches('/');

        // Root simple index
        if path == "simple" || path == "simple/" {
            return Ok(PypiPackageInfo {
                name: None,
                version: None,
                filename: None,
                is_simple_index: true,
                is_package_index: false,
            });
        }

        // Package simple index: simple/<package>/
        if let Some(rest) = path.strip_prefix("simple/") {
            let parts: Vec<&str> = rest.trim_end_matches('/').split('/').collect();
            if parts.len() == 1 && !parts[0].is_empty() {
                return Ok(PypiPackageInfo {
                    name: Some(Self::normalize_name(parts[0])),
                    version: None,
                    filename: None,
                    is_simple_index: false,
                    is_package_index: true,
                });
            }
        }

        // Package file: packages/<package>/<version>/<filename>
        if let Some(rest) = path.strip_prefix("packages/") {
            let parts: Vec<&str> = rest.split('/').collect();
            if parts.len() >= 3 {
                let name = Self::normalize_name(parts[0]);
                let version = parts[1].to_string();
                let filename = parts[2..].join("/");
                return Ok(PypiPackageInfo {
                    name: Some(name),
                    version: Some(version),
                    filename: Some(filename),
                    is_simple_index: false,
                    is_package_index: false,
                });
            }
        }

        // Direct package file with wheel or sdist
        if path.ends_with(".whl") || path.ends_with(".tar.gz") || path.ends_with(".zip") {
            let filename = path.rsplit('/').next().unwrap_or(path);
            let info = Self::parse_filename(filename)?;
            return Ok(info);
        }

        Err(AppError::Validation(format!(
            "Invalid PyPI path format: {}",
            path
        )))
    }

    /// Parse wheel or sdist filename to extract metadata
    pub fn parse_filename(filename: &str) -> Result<PypiPackageInfo> {
        if filename.ends_with(".whl") {
            Self::parse_wheel_filename(filename)
        } else if filename.ends_with(".tar.gz") {
            Self::parse_sdist_filename(filename)
        } else if filename.ends_with(".zip") {
            Self::parse_sdist_zip_filename(filename)
        } else {
            Err(AppError::Validation(format!(
                "Unknown Python package format: {}",
                filename
            )))
        }
    }

    /// Parse wheel filename according to PEP 427
    /// Format: {distribution}-{version}(-{build tag})?-{python tag}-{abi tag}-{platform tag}.whl
    fn parse_wheel_filename(filename: &str) -> Result<PypiPackageInfo> {
        let name = filename.trim_end_matches(".whl");
        let parts: Vec<&str> = name.split('-').collect();

        if parts.len() < 5 {
            return Err(AppError::Validation(format!(
                "Invalid wheel filename format: {}",
                filename
            )));
        }

        // First part is distribution name, second is version
        // Then optional build tag, then python tag, abi tag, platform tag
        let distribution = Self::normalize_name(parts[0]);
        let version = parts[1].to_string();

        Ok(PypiPackageInfo {
            name: Some(distribution),
            version: Some(version),
            filename: Some(filename.to_string()),
            is_simple_index: false,
            is_package_index: false,
        })
    }

    /// Parse source distribution filename
    /// Format: {name}-{version}.tar.gz
    fn parse_sdist_filename(filename: &str) -> Result<PypiPackageInfo> {
        let name = filename.trim_end_matches(".tar.gz");
        let parts: Vec<&str> = name.rsplitn(2, '-').collect();

        if parts.len() != 2 {
            return Err(AppError::Validation(format!(
                "Invalid sdist filename format: {}",
                filename
            )));
        }

        let version = parts[0].to_string();
        let distribution = Self::normalize_name(parts[1]);

        Ok(PypiPackageInfo {
            name: Some(distribution),
            version: Some(version),
            filename: Some(filename.to_string()),
            is_simple_index: false,
            is_package_index: false,
        })
    }

    /// Parse zip source distribution filename
    fn parse_sdist_zip_filename(filename: &str) -> Result<PypiPackageInfo> {
        let name = filename.trim_end_matches(".zip");
        let parts: Vec<&str> = name.rsplitn(2, '-').collect();

        if parts.len() != 2 {
            return Err(AppError::Validation(format!(
                "Invalid zip sdist filename format: {}",
                filename
            )));
        }

        let version = parts[0].to_string();
        let distribution = Self::normalize_name(parts[1]);

        Ok(PypiPackageInfo {
            name: Some(distribution),
            version: Some(version),
            filename: Some(filename.to_string()),
            is_simple_index: false,
            is_package_index: false,
        })
    }

    /// Normalize package name according to PEP 503
    /// Replace any runs of non-alphanumeric characters with a single hyphen
    pub fn normalize_name(name: &str) -> String {
        let mut result = String::new();
        let mut last_was_separator = true;

        for c in name.chars() {
            if c.is_ascii_alphanumeric() {
                result.push(c.to_ascii_lowercase());
                last_was_separator = false;
            } else if !last_was_separator {
                result.push('-');
                last_was_separator = true;
            }
        }

        // Remove trailing separator
        if result.ends_with('-') {
            result.pop();
        }

        result
    }

    /// Extract the version from a PyPI filename (wheel or sdist), stripping a
    /// PEP 658 `.metadata` suffix first. Reuses [`Self::parse_filename`] so the
    /// guard and the publish/index paths agree on parsing. Returns `None` for
    /// unparseable names; the version is the one encoded in the filename, which
    /// for PEP 427-escaped versions may differ from the stored metadata version.
    pub fn version_from_filename(filename: &str) -> Option<String> {
        let filename = filename.strip_suffix(".metadata").unwrap_or(filename);
        Self::parse_filename(filename)
            .ok()
            .and_then(|info| info.version)
    }

    /// Canonicalize a PEP 440 version into a comparable string.
    ///
    /// Two versions that PEP 440 considers equal produce the same output, so
    /// `1.0` == `1.0.0`, `1.0a1` == `1.0-alpha-1`, `1.0.post1` == `1.0-1`, and
    /// the local-version separators a PEP 427 filename escapes to `_`
    /// (`1.0+abc.def` vs `1.0_abc_def`) compare equal to the stored metadata
    /// form. Returns `None` for input that is not recognisably PEP 440; callers
    /// fall back to exact matching in that case.
    pub fn canonical_version(version: &str) -> Option<String> {
        let parts = parse_pep440(version)?;

        let release = parts
            .release
            .iter()
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(".");
        let mut out = format!("{}!{}", parts.epoch, release);
        if let Some((label, n)) = parts.pre {
            out.push_str(&format!("{}{}", label, n));
        }
        if let Some(n) = parts.post {
            out.push_str(&format!(".post{}", n));
        }
        if let Some(n) = parts.dev {
            out.push_str(&format!(".dev{}", n));
        }
        if let Some(local) = parts.local {
            out.push('+');
            out.push_str(&local.join("."));
        }
        Some(out)
    }

    /// Whether a PEP 440 version is a pre-release (`aN` / `bN` / `rcN`) or a
    /// development release (`.devN`) — what Warehouse ranks after every final
    /// release when it picks the release a project's `/json` describes
    /// (#3783). `None` for input that is not recognisably PEP 440.
    pub fn is_prerelease(version: &str) -> Option<bool> {
        let parts = parse_pep440(version)?;
        Some(parts.pre.is_some() || parts.dev.is_some())
    }

    /// Ordering key for a PEP 440 version, for sorting version lists.
    ///
    /// `canonical_version` answers "are these the same version?"; this answers
    /// "which is newer?". Both are built from the same [`parse_pep440`] output,
    /// so they cannot disagree about how a version decomposes.
    ///
    /// Ordering follows PEP 440: epoch, then release compared component-wise
    /// (trailing zeros stripped, so `1.0 == 1.0.0`), then
    /// `dev < pre < final < post`, with local versions sorting after the
    /// public version they qualify. Returns `None` for input that is not
    /// recognisably PEP 440 — callers decide how to order unparseable values.
    pub fn pep440_sort_key(version: &str) -> Option<Pep440Key> {
        let parts = parse_pep440(version)?;

        // Mirrors the sort key in pypa/packaging (`Version._cmpkey`).
        let pre = match (parts.pre, parts.post, parts.dev) {
            // A `.devN` with no pre/post sorts before every other spelling of
            // the same release, including its own pre-releases.
            (None, None, Some(_)) => Pep440Pre::DevOnly,
            // A final release sorts after all of its pre-releases.
            (None, _, _) => Pep440Pre::Final,
            (Some((label, n)), _, _) => {
                let rank = match label {
                    "a" => 0,
                    "b" => 1,
                    _ => 2,
                };
                Pep440Pre::Pre(rank, n)
            }
        };

        Some(Pep440Key {
            epoch: parts.epoch,
            release: parts.release,
            pre,
            post: parts.post.map_or(Pep440Post::NoPost, Pep440Post::Post),
            dev: parts.dev.map_or(Pep440Dev::NoDev, Pep440Dev::Dev),
            local: parts
                .local
                .unwrap_or_default()
                .into_iter()
                .map(|seg| match seg.parse::<u64>() {
                    Ok(n) => Pep440LocalSeg::Num(n),
                    Err(_) => Pep440LocalSeg::Alpha(seg),
                })
                .collect(),
        })
    }

    /// Extract metadata from PKG-INFO or METADATA file in sdist
    pub fn extract_sdist_metadata(content: &[u8]) -> Result<PkgInfo> {
        Self::extract_sdist_metadata_reader(content)
    }

    /// Streaming variant of [`Self::extract_sdist_metadata`] that reads the
    /// gzip'd tar straight from any [`Read`] (e.g. the staged upload scratch
    /// file) instead of a fully-buffered slice, so a multi-gigabyte body is
    /// never held in memory (#3107). The `PKG-INFO` read is capped at
    /// [`MAX_PKG_INFO_BYTES`].
    pub fn extract_sdist_metadata_reader<R: Read>(reader: R) -> Result<PkgInfo> {
        use crate::util::bounded_archive::{budgeted, is_decompression_budget_breach};

        // The total-byte budget (#2556) wraps the decoded stream BEFORE
        // `tar::Archive::new`, and it has to (#3672): `tar` inflates GNU
        // LongName/LongLink and PAX extension records inside `entries().next()`,
        // so the per-entry cap below runs only after such a record has already
        // been read in full. Same placement as #3526 / #3662.
        let gz = MultiGzDecoder::new(reader);
        let mut archive = Archive::new(budgeted(gz));

        // A budget breach surfaces as an `io::Error` during the walk; keep it
        // apart from a corrupt tarball so the upload gate can refuse it.
        let walk_err = |context: &str, e: &std::io::Error| -> AppError {
            if is_decompression_budget_breach(e) {
                AppError::Validation(SDIST_DECOMPRESSION_BUDGET_MSG.to_string())
            } else {
                AppError::Validation(format!("{}: {}", context, e))
            }
        };

        for entry in archive
            .entries()
            .map_err(|e| walk_err("Invalid tarball", &e))?
        {
            let entry = entry.map_err(|e| walk_err("Invalid tarball entry", &e))?;

            // Look for PKG-INFO in the root of the package
            let is_pkg_info = {
                let path = entry
                    .path()
                    .map_err(|e| AppError::Validation(format!("Invalid path in tarball: {}", e)))?;
                path.ends_with("PKG-INFO")
            };
            if is_pkg_info {
                let mut content = Vec::new();
                entry
                    .take(MAX_PKG_INFO_BYTES)
                    .read_to_end(&mut content)
                    .map_err(|e| AppError::Validation(format!("Failed to read PKG-INFO: {}", e)))?;

                // Old packages carry Latin-1 author names.
                return Self::parse_pkg_info(&String::from_utf8_lossy(&content));
            }
        }

        Err(AppError::Validation(
            "PKG-INFO not found in source distribution".to_string(),
        ))
    }

    /// Extract METADATA from wheel file
    pub fn extract_wheel_metadata(content: &[u8]) -> Result<PkgInfo> {
        Self::extract_wheel_metadata_reader(std::io::Cursor::new(content))
    }

    /// Streaming variant of [`Self::extract_wheel_metadata`]. A wheel is a ZIP,
    /// so the reader must be [`Seek`]: the ZIP central directory lives at the
    /// end of the file and only the single `METADATA` entry is inflated, so
    /// this reads a bounded amount regardless of the (up to 10 GiB) body size
    /// (#3107). The `METADATA` read is capped at [`MAX_PKG_INFO_BYTES`].
    pub fn extract_wheel_metadata_reader<R: Read + Seek>(reader: R) -> Result<PkgInfo> {
        Self::extract_wheel_metadata_reader_limited(reader, MAX_WHEEL_METADATA_LOOKUP_ENTRIES)
    }

    /// `_limited` seam for [`Self::extract_wheel_metadata_reader`]. A wheel
    /// whose central directory declares more than `max_entries` entries is
    /// refused before it is parsed (GHSA-3c26-mq3c-g9vc), and entries are
    /// matched by their central-directory names, so only the METADATA entry
    /// is opened.
    pub fn extract_wheel_metadata_reader_limited<R: Read + Seek>(
        reader: R,
        max_entries: u64,
    ) -> Result<PkgInfo> {
        let mut archive =
            crate::util::bounded_archive::open_ingest_zip_limited(reader, max_entries)?
                .map_err(|e| AppError::Validation(format!("Invalid wheel file: {}", e)))?;

        for i in 0..archive.len() {
            let name = archive
                .name_for_index(i)
                .ok_or_else(|| AppError::Validation("Failed to read wheel entry".to_string()))?
                .map_err(|e| {
                    AppError::Validation(format!("Failed to read wheel entry name: {}", e))
                })?
                .into_owned();

            // The ROOT `{name}-{version}.dist-info/METADATA` only (#3886): the
            // same predicate the `.metadata` sidecar serves by, so a vendored
            // decoy earlier in the archive cannot be what upload validates.
            if is_wheel_core_metadata_entry(&name) {
                let file = archive.by_index(i).map_err(|e| {
                    AppError::Validation(format!("Failed to read wheel entry: {}", e))
                })?;
                let mut content = Vec::new();
                file.take(MAX_PKG_INFO_BYTES)
                    .read_to_end(&mut content)
                    .map_err(|e| AppError::Validation(format!("Failed to read METADATA: {}", e)))?;

                return Self::parse_pkg_info(&String::from_utf8_lossy(&content));
            }
        }

        Err(AppError::Validation(
            "METADATA not found in wheel file".to_string(),
        ))
    }

    /// Enforce that a distribution's embedded `METADATA`/`PKG-INFO` agrees with
    /// the name (and, for wheels, version) it is being published under.
    ///
    /// Shared by [`FormatHandler::validate`] (buffered) and
    /// [`Self::validate_upload_file`] (streaming) so the two entry points can
    /// never disagree about what a match is — the recurring failure mode when
    /// PyPI name/version logic is duplicated (#3077 / #3179 / #3183 / #3186).
    ///
    /// * Names are compared in PEP 503 normalized form (`expected_name` is
    ///   already normalized; the metadata name is normalized here).
    /// * Versions match on either byte equality or PEP 440 equivalence
    ///   ([`Self::canonical_version`]), so `1.0` and `1.0.0`, or a metadata
    ///   `1.0+abc` and its filename-escaped form, are not spuriously rejected.
    fn enforce_declared_identity(
        expected_name: Option<&str>,
        expected_version: Option<&str>,
        pkg_info: &PkgInfo,
    ) -> Result<()> {
        if let Some(expected_name) = expected_name {
            let metadata_name = Self::normalize_name(&pkg_info.name);
            if metadata_name != expected_name {
                return Err(AppError::Validation(format!(
                    "Package name mismatch: declared '{}' but distribution metadata says '{}'",
                    expected_name, pkg_info.name
                )));
            }
        }

        if let Some(expected_version) = expected_version {
            if !Self::versions_match(&pkg_info.version, expected_version) {
                return Err(AppError::Validation(format!(
                    "Version mismatch: declared '{}' but distribution metadata says '{}'",
                    expected_version, pkg_info.version
                )));
            }
        }

        Ok(())
    }

    /// Two PyPI versions are the same iff they are byte-equal or PEP 440 equal.
    fn versions_match(a: &str, b: &str) -> bool {
        a == b
            || matches!(
                (Self::canonical_version(a), Self::canonical_version(b)),
                (Some(x), Some(y)) if x == y
            )
    }

    /// A version as two spellings of it compare equal: the PEP 440 canonical form,
    /// else the text with every run of other characters as one separator.
    fn comparable_version(version: &str) -> String {
        Self::canonical_version(version).unwrap_or_else(|| Self::normalize_name(version))
    }

    /// The project (normalized), the version as written, and the build and tags
    /// (lowercased) a wheel file name spells (PEP 427).
    fn wheel_identity(filename: &str) -> Option<(String, &str, String)> {
        let parts: Vec<&str> = filename.strip_suffix(".whl")?.split('-').collect();
        matches!(parts.len(), 5 | 6).then(|| {
            (
                Self::normalize_name(parts[0]),
                parts[1],
                parts[2..].join("-").to_ascii_lowercase(),
            )
        })
    }

    /// An sdist file name without its extension, and the extension.
    fn split_sdist(filename: &str) -> Option<(&str, &str)> {
        [".tar.gz", ".zip"]
            .into_iter()
            .find_map(|ext| filename.strip_suffix(ext).map(|stem| (stem, ext)))
    }

    /// The version an sdist file name writes after `project` (normalized). Older
    /// names keep the project's own hyphens and a version can hold some too, so
    /// the project decides where the name ends.
    fn sdist_version<'a>(stem: &'a str, project: &str) -> Option<&'a str> {
        let (at, _) = stem
            .rmatch_indices('-')
            .find(|(at, _)| Self::normalize_name(&stem[..*at]) == project)?;
        Some(&stem[at + 1..])
    }

    /// Whether `filename` is a file an installer can take from an index: a wheel,
    /// an sdist, or a legacy egg or `.tar.bz2`.
    pub fn is_distribution_filename(filename: &str) -> bool {
        Self::parse_filename(filename).is_ok()
            || filename.ends_with(".egg")
            || filename.ends_with(".tar.bz2")
    }

    /// Refuse a wheel or sdist whose file name spells another project or version
    /// than the ones it is uploaded as (GHSA-wprr-wrrq-4m66). An installer reads
    /// both from the file name. `project` is normalized. Other extensions spell
    /// no version that can be read reliably and are not checked.
    pub fn check_upload_filename(project: &str, version: &str, filename: &str) -> Result<()> {
        let spelled = if filename.ends_with(".whl") {
            Self::wheel_identity(filename)
                .filter(|(name, _, _)| name == project)
                .map(|(_, version, _)| version)
        } else if let Some((stem, _)) = Self::split_sdist(filename) {
            Self::sdist_version(stem, project)
        } else {
            return Ok(());
        };
        // A file name writes `1.0+cu118` as `1.0_cu118` and `1.0-5-gabc` as
        // `1.0_5_gabc`, which PEP 440 does not read.
        let same = |spelled: &str| {
            Self::versions_match(spelled, version)
                || Self::normalize_name(spelled) == Self::normalize_name(version)
        };
        if spelled.is_some_and(same) {
            Ok(())
        } else {
            Err(AppError::Validation(
                "Filename mismatch: the file name must name the project and version it is \
                 uploaded as"
                    .to_string(),
            ))
        }
    }

    /// What a release file of `project` (normalized) is, whatever the spelling of
    /// its name: a wheel by version, build and tags, an sdist by version and
    /// extension, anything else by its file name (GHSA-wprr-wrrq-4m66).
    pub fn release_file_key(filename: &str, project: &str) -> String {
        if let Some((name, version, tags)) = Self::wheel_identity(filename) {
            let version = Self::comparable_version(version);
            return format!("{name}-{version}-{tags}.whl");
        }
        Self::split_sdist(filename)
            .and_then(|(stem, ext)| {
                Self::sdist_version(stem, project)
                    .map(|version| format!("{project}-{}{ext}", Self::comparable_version(version)))
            })
            .unwrap_or_else(|| filename.to_string())
    }

    /// Validate an uploaded PyPI distribution against the name/version it is
    /// being published under, reading the archive metadata directly from the
    /// staged scratch file (#3107).
    ///
    /// This is the check `FormatHandler::validate` was written for but which had
    /// no call site. It is expressed over a streaming [`Read`]/[`Seek`] rather
    /// than `&Bytes` because a twine upload body can be up to
    /// `max_upload_size_bytes` (10 GiB by default) and is spooled to disk, never
    /// buffered — so the trait's `&Bytes` signature cannot be the literal call
    /// site. Both paths funnel through [`Self::enforce_declared_identity`].
    ///
    /// A body that does not parse as the declared archive type carries no
    /// metadata to contradict its declared identity, so it is passed through
    /// here: malformed content is the scan/quarantine pipeline's concern, and
    /// rejecting it is a separate policy from this name/version-consistency
    /// gate. Only a distribution that *does* carry metadata and disagrees with
    /// its declared name/version is rejected.
    ///
    /// Specs: wheel filename + `.dist-info/METADATA` (PEP 427), sdist filename +
    /// `PKG-INFO` (PEP 625 / PEP 643), name normalization (PEP 503), version
    /// equivalence (PEP 440).
    ///
    /// Returns the metadata it parsed (`None` when the archive carried none),
    /// so the upload path can store the distribution's own `Classifier:` /
    /// `Home-page:` / `Project-URL:` fields without walking the archive a
    /// second time — the legacy JSON API and XML-RPC `browse` read them back
    /// (#3783).
    pub fn validate_upload_file<R: Read + Seek>(
        expected_name: &str,
        expected_version: &str,
        filename: &str,
        reader: R,
    ) -> Result<Option<PkgInfo>> {
        if filename.ends_with(".whl") {
            match Self::extract_wheel_metadata_reader(reader) {
                Ok(pkg_info) => {
                    Self::enforce_declared_identity(
                        Some(expected_name),
                        Some(expected_version),
                        &pkg_info,
                    )?;
                    Ok(Some(pkg_info))
                }
                // A wheel over the entry ceiling is refused, not passed
                // through: storing it would make every later walk parse its
                // central directory (GHSA-3c26-mq3c-g9vc).
                Err(e) if crate::util::bounded_archive::is_zip_entry_count_refusal(&e) => Err(e),
                // Unparseable / metadata-less wheel: nothing to contradict.
                Err(_) => Ok(None),
            }
        } else if filename.ends_with(".tar.gz") {
            match Self::extract_sdist_metadata_reader(reader) {
                // Sdist filenames do not carry a build/python tag, but the
                // PKG-INFO version is authoritative; the name is the field a
                // confusion upload gets wrong, so — matching the historical
                // `validate()` behaviour — the sdist path checks the name.
                Ok(pkg_info) => {
                    Self::enforce_declared_identity(Some(expected_name), None, &pkg_info)?;
                    Ok(Some(pkg_info))
                }
                // A decompression-budget breach is not "no metadata": the
                // archive is a suspected bomb, and storing it would make every
                // later walk (serve, scan, `parse_metadata`) pay the budget
                // again (#3672). Refuse it; other parse failures stay lenient.
                Err(AppError::Validation(msg)) if msg == SDIST_DECOMPRESSION_BUDGET_MSG => {
                    Err(AppError::Validation(msg))
                }
                Err(_) => Ok(None),
            }
        } else {
            Ok(None)
        }
    }

    /// Parse PKG-INFO or METADATA content (RFC 822 format). The headers end at the
    /// first empty line: what follows is the description, whose lines can look like
    /// fields. The first `Name` and the first `Version` are the package's.
    pub fn parse_pkg_info(content: &str) -> Result<PkgInfo> {
        let mut info = PkgInfo::default();
        let mut current_key: Option<String> = None;
        let mut current_value = String::new();

        for line in content.lines() {
            if line.is_empty() && current_key.is_some() {
                break;
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                // Continuation line
                if current_key.is_some() {
                    current_value.push('\n');
                    current_value.push_str(line.trim());
                }
            } else if let Some(colon_pos) = line.find(':') {
                // New field - save previous if exists
                if let Some(key) = current_key.take() {
                    Self::set_pkg_info_field(&mut info, &key, &current_value);
                }

                let key = line[..colon_pos].to_string();
                let value = line[colon_pos + 1..].trim().to_string();
                current_key = Some(key);
                current_value = value;
            }
        }

        // Save the last field
        if let Some(key) = current_key {
            Self::set_pkg_info_field(&mut info, &key, &current_value);
        }

        if info.name.is_empty() {
            return Err(AppError::Validation(
                "PKG-INFO missing required Name field".to_string(),
            ));
        }

        Ok(info)
    }

    fn set_pkg_info_field(info: &mut PkgInfo, key: &str, value: &str) {
        match key.to_lowercase().as_str() {
            "metadata-version" => info.metadata_version = Some(value.to_string()),
            "name" if info.name.is_empty() => info.name = value.to_string(),
            "version" if info.version.is_empty() => info.version = value.to_string(),
            "summary" => info.summary = Some(value.to_string()),
            "description" => info.description = Some(value.to_string()),
            "description-content-type" => info.description_content_type = Some(value.to_string()),
            "keywords" => {
                info.keywords = Some(value.split(',').map(|s| s.trim().to_string()).collect())
            }
            "home-page" => info.home_page = Some(value.to_string()),
            "download-url" => info.download_url = Some(value.to_string()),
            "author" => info.author = Some(value.to_string()),
            "author-email" => info.author_email = Some(value.to_string()),
            "maintainer" => info.maintainer = Some(value.to_string()),
            "maintainer-email" => info.maintainer_email = Some(value.to_string()),
            // PEP 639 expressions take precedence over the older free-form
            // field regardless of header order.
            "license-expression" if !value.trim().is_empty() => {
                info.license = Some(value.to_string())
            }
            "license" if info.license.is_none() => info.license = Some(value.to_string()),
            "classifier" => {
                info.classifiers
                    .get_or_insert_with(Vec::new)
                    .push(value.to_string());
            }
            "platform" => {
                info.platforms
                    .get_or_insert_with(Vec::new)
                    .push(value.to_string());
            }
            "requires-python" => info.requires_python = Some(value.to_string()),
            "requires-dist" => {
                info.requires_dist
                    .get_or_insert_with(Vec::new)
                    .push(value.to_string());
            }
            "provides-extra" => {
                info.provides_extra
                    .get_or_insert_with(Vec::new)
                    .push(value.to_string());
            }
            "project-url" => {
                let parts: Vec<&str> = value.splitn(2, ',').collect();
                if parts.len() == 2 {
                    info.project_urls
                        .get_or_insert_with(HashMap::new)
                        .insert(parts[0].trim().to_string(), parts[1].trim().to_string());
                }
            }
            _ => {}
        }
    }

    /// Render the PEP 503 root simple index (`simple/`) as HTML: one
    /// `<a href="/pypi/<repo_key>/simple/<name>/">name</a>` link per known
    /// project. `repo_key` and every `package` name are HTML-escaped before
    /// interpolation (defense-in-depth; `package` names are already PEP 503
    /// normalised at the call site, but the escape keeps a future regression
    /// from introducing stored XSS).
    ///
    /// Kept pure (returns the body string) so the anchor-rendering rules are
    /// unit-testable without standing up an HTTP handler, a DB, or a storage
    /// backend. The HTTP handler wraps the returned body with the PEP 503
    /// response headers (Content-Type, CSP, nosniff).
    pub fn render_simple_root_html(repo_key: &str, packages: &[String]) -> String {
        let escaped_repo_key = html_escape_pep503(repo_key);
        let mut html = String::from(
            "<!DOCTYPE html>\n<html>\n<head><meta name=\"pypi:repository-version\" \
             content=\"1.0\"/><title>Simple Index</title></head>\n<body>\n\
             <h1>Simple Index</h1>\n",
        );
        for package in packages {
            let escaped = html_escape_pep503(package);
            html.push_str(&format!(
                "<a href=\"/pypi/{}/simple/{}/\">{}</a><br/>\n",
                escaped_repo_key, escaped, escaped
            ));
        }
        html.push_str("</body>\n</html>\n");
        html
    }
}

/// The pre-release position of a version, ordered `dev < pre < final`.
///
/// Variant order is the sort order — `derive(Ord)` on an enum compares by
/// declaration order, so these must not be reordered.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Pep440Pre {
    /// A `.devN` with no pre/post qualifier: sorts before everything.
    DevOnly,
    /// `aN` / `bN` / `rcN`, ranked 0/1/2.
    Pre(u8, u64),
    /// No pre-release: a final release sorts after its pre-releases.
    Final,
}

/// Post-release position: absent sorts before any `.postN`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Pep440Post {
    NoPost,
    Post(u64),
}

/// Dev-release position: a `.devN` sorts before the same version without one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Pep440Dev {
    Dev(u64),
    NoDev,
}

/// One local-version segment. Alphabetic segments sort before numeric ones,
/// matching pypa/packaging.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Pep440LocalSeg {
    Alpha(String),
    Num(u64),
}

/// Total ordering key for a PEP 440 version. Field order is the comparison
/// order, so these must not be reordered. Built by
/// [`PypiHandler::pep440_sort_key`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pep440Key {
    epoch: u64,
    release: Vec<u64>,
    pre: Pep440Pre,
    post: Pep440Post,
    dev: Pep440Dev,
    /// Empty when the version has no local part, which sorts first.
    local: Vec<Pep440LocalSeg>,
}

/// The decomposed parts of a PEP 440 version.
///
/// Single source of truth for how a version string is read. Both
/// `canonical_version` (the equality key) and `pep440_sort_key` (the ordering
/// key) are derived from this, so the two can never drift apart.
struct Pep440Parts {
    epoch: u64,
    /// Trailing-zero-stripped release components.
    release: Vec<u64>,
    /// Normalised pre-release label (`a`/`b`/`rc`) and its number.
    pre: Option<(&'static str, u64)>,
    post: Option<u64>,
    dev: Option<u64>,
    /// Validated, lowercased local-version segments.
    local: Option<Vec<String>>,
}

/// PEP 440's version grammar: `packaging.version.VERSION_PATTERN`, group for
/// group, case-insensitive and anchored the way `packaging` anchors it
/// (surrounding whitespace allowed). `\A`/`\z` rather than `^`/`$` so a
/// trailing newline is whitespace to strip, never a silent accept.
static PEP440_RE: once_cell::sync::Lazy<regex::Regex> = once_cell::sync::Lazy::new(|| {
    regex::Regex::new(concat!(
        // Letters and digits are ASCII-only (`-u`); only the surrounding
        // whitespace is Unicode, as in Python.
        r"\A\s*(?i-u:v?",
        r"(?:(?P<epoch>[0-9]+)!)?",
        r"(?P<release>[0-9]+(?:\.[0-9]+)*)",
        r"(?P<pre>[-_.]?(?P<pre_l>alpha|a|b|beta|c|rc|pre|preview)[-_.]?(?P<pre_n>[0-9]+)?)?",
        r"(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?:post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?",
        r"(?P<dev>[-_.]?dev[-_.]?(?P<dev_n>[0-9]+)?)?",
        r"(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?",
        r")\s*\z",
    ))
    .expect("PEP 440 version pattern is a valid regex")
});

/// Parse a PEP 440 version into its components, or `None` if the input is not
/// a PEP 440 version.
///
/// Accepts exactly what `packaging.version.Version` accepts, with one
/// difference: a number too large for `u64` is `None` here (Python integers
/// are unbounded). It used to read as `0`, which made
/// `99999999999999999999` the same version as `0`.
/// `pep440_reference_vectors` holds this to `packaging`'s own answers.
fn parse_pep440(version: &str) -> Option<Pep440Parts> {
    let caps = PEP440_RE.captures(version)?;
    let number = |name: &str| -> Option<Option<u64>> {
        match caps.name(name) {
            None => Some(None),
            Some(m) => m.as_str().parse::<u64>().ok().map(Some),
        }
    };

    let epoch = number("epoch")?.unwrap_or(0);

    let mut release = caps["release"]
        .split('.')
        .map(|n| n.parse::<u64>().ok())
        .collect::<Option<Vec<u64>>>()?;
    while release.len() > 1 && release.last() == Some(&0) {
        release.pop();
    }

    let pre = match caps.name("pre_l") {
        None => None,
        Some(label) => {
            let label = match label.as_str().to_ascii_lowercase().as_str() {
                "a" | "alpha" => "a",
                "b" | "beta" => "b",
                _ => "rc", // c, rc, pre, preview
            };
            Some((label, number("pre_n")?.unwrap_or(0)))
        }
    };

    // `-N` is the implicit post release; `post` / `rev` / `r` with no number is 0.
    let post = match caps.name("post") {
        None => None,
        Some(_) => Some(match number("post_n1")? {
            Some(n) => n,
            None => number("post_n2")?.unwrap_or(0),
        }),
    };

    let dev = match caps.name("dev") {
        None => None,
        Some(_) => Some(number("dev_n")?.unwrap_or(0)),
    };

    // Local segments are compared numerically when all digits, so one that
    // does not fit `u64` cannot be ordered and the version is not parsed.
    let local = match caps.name("local") {
        None => None,
        Some(local) => {
            let segments: Vec<String> = local
                .as_str()
                .split(['.', '-', '_'])
                .map(str::to_ascii_lowercase)
                .collect();
            if segments
                .iter()
                .any(|s| s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_err())
            {
                return None;
            }
            Some(segments)
        }
    };

    Some(Pep440Parts {
        epoch,
        release,
        pre,
        post,
        dev,
        local,
    })
}

/// Minimal HTML escaper for the PEP 503 simple-index renderer. Escapes the
/// five characters that are unsafe to interpolate into element text or a
/// double-quoted attribute value.
fn html_escape_pep503(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

impl Default for PypiHandler {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl FormatHandler for PypiHandler {
    fn format(&self) -> RepositoryFormat {
        RepositoryFormat::Pypi
    }

    async fn parse_metadata(&self, path: &str, content: &Bytes) -> Result<serde_json::Value> {
        let info = Self::parse_path(path)?;

        let mut metadata = serde_json::json!({});

        if let Some(name) = &info.name {
            metadata["name"] = serde_json::Value::String(name.clone());
        }

        if let Some(version) = &info.version {
            metadata["version"] = serde_json::Value::String(version.clone());
        }

        if let Some(filename) = &info.filename {
            metadata["filename"] = serde_json::Value::String(filename.clone());
        }

        metadata["is_simple_index"] = serde_json::Value::Bool(info.is_simple_index);
        metadata["is_package_index"] = serde_json::Value::Bool(info.is_package_index);

        // If it's a package file, try to extract metadata
        if let Some(filename) = info.filename.as_ref().filter(|_| !content.is_empty()) {
            let pkg_info_result = if filename.ends_with(".whl") {
                Self::extract_wheel_metadata(content)
            } else if filename.ends_with(".tar.gz") {
                Self::extract_sdist_metadata(content)
            } else {
                Err(AppError::Validation("Unsupported format".to_string()))
            };

            if let Ok(pkg_info) = pkg_info_result {
                metadata["pkg_info"] = serde_json::to_value(&pkg_info)?;
            }
        }

        Ok(metadata)
    }

    async fn validate(&self, path: &str, content: &Bytes) -> Result<()> {
        let info = Self::parse_path(path)?;

        // Validate package files
        if let Some(filename) = info.filename.as_ref().filter(|_| !content.is_empty()) {
            // Wheels carry a name and a version to check; sdists carry a name.
            if filename.ends_with(".whl") {
                let pkg_info = Self::extract_wheel_metadata(content)?;
                Self::enforce_declared_identity(
                    info.name.as_deref(),
                    info.version.as_deref(),
                    &pkg_info,
                )?;
            } else if filename.ends_with(".tar.gz") {
                let pkg_info = Self::extract_sdist_metadata(content)?;
                Self::enforce_declared_identity(info.name.as_deref(), None, &pkg_info)?;
            }
        }

        Ok(())
    }

    async fn generate_index(&self) -> Result<Option<Vec<(String, Bytes)>>> {
        // Simple index is generated on demand based on DB state
        Ok(None)
    }
}

/// PyPI package path info
#[derive(Debug)]
pub struct PypiPackageInfo {
    pub name: Option<String>,
    pub version: Option<String>,
    pub filename: Option<String>,
    pub is_simple_index: bool,
    pub is_package_index: bool,
}

/// PKG-INFO / METADATA structure
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct PkgInfo {
    pub metadata_version: Option<String>,
    pub name: String,
    pub version: String,
    pub summary: Option<String>,
    pub description: Option<String>,
    pub description_content_type: Option<String>,
    pub keywords: Option<Vec<String>>,
    pub home_page: Option<String>,
    pub download_url: Option<String>,
    pub author: Option<String>,
    pub author_email: Option<String>,
    pub maintainer: Option<String>,
    pub maintainer_email: Option<String>,
    pub license: Option<String>,
    pub classifiers: Option<Vec<String>>,
    pub platforms: Option<Vec<String>>,
    pub requires_python: Option<String>,
    pub requires_dist: Option<Vec<String>>,
    pub provides_extra: Option<Vec<String>>,
    pub project_urls: Option<HashMap<String, String>>,
}

/// Generate simple index HTML for root
pub fn generate_simple_root_index(packages: &[String]) -> String {
    let mut html = String::from(
        "<!DOCTYPE html>\n<html>\n<head>\n<title>Simple Index</title>\n</head>\n<body>\n<h1>Simple Index</h1>\n",
    );

    for package in packages {
        let normalized = PypiHandler::normalize_name(package);
        html.push_str(&format!(
            "<a href=\"/simple/{}/\">{}</a><br/>\n",
            normalized, package
        ));
    }

    html.push_str("</body>\n</html>\n");
    html
}

/// Generate simple index HTML for a package
pub fn generate_simple_package_index(
    package_name: &str,
    files: &[(String, String, Option<String>)], // (filename, url, hash)
) -> String {
    let mut html = String::from("<!DOCTYPE html>\n<html>\n<head>\n<meta name=\"pypi:repository-version\" content=\"1.0\"/>\n");
    html.push_str(&format!("<title>Links for {}</title>\n", package_name));
    html.push_str("</head>\n<body>\n");
    html.push_str(&format!("<h1>Links for {}</h1>\n", package_name));

    for (filename, url, hash) in files {
        let hash_attr = hash
            .as_ref()
            .map(|h| format!(" data-dist-info-metadata=\"sha256={}\"", h))
            .unwrap_or_default();

        html.push_str(&format!(
            "<a href=\"{}\"{}>{}</a><br/>\n",
            url, hash_attr, filename
        ));
    }

    html.push_str("</body>\n</html>\n");
    html
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// #3886 review: upload validation reads the SAME METADATA the PEP 658
    /// sidecar serves — the root dist-info — not a vendored decoy that sits
    /// earlier in the archive. Before, the first `contains(".dist-info/")`
    /// match won, so the name/version binding checked the decoy.
    #[test]
    fn extract_wheel_metadata_ignores_vendored_decoy_3886() {
        use std::io::Write;

        let mut cursor = std::io::Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(&mut cursor);
        let options: zip::write::FileOptions<'_, '_, ()> =
            zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zip.start_file("demo/_vendor/decoy-9.9.dist-info/METADATA", options)
            .unwrap();
        zip.write_all(b"Metadata-Version: 2.1\nName: decoy\nVersion: 9.9\n")
            .unwrap();
        zip.start_file("demo-1.0.dist-info/METADATA", options)
            .unwrap();
        zip.write_all(b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n")
            .unwrap();
        zip.finish().unwrap();

        let info = PypiHandler::extract_wheel_metadata(&cursor.into_inner()).unwrap();
        assert_eq!(info.name, "demo");
        assert_eq!(info.version, "1.0");
    }

    // ========================================================================
    // render_simple_root_html tests (B8): the PEP 503 root index must emit
    // one `<a>` anchor per known project. The regression was a Remote repo
    // returning a non-empty page with ZERO anchors because the package list
    // was empty; here we assert anchors are present for known packages.
    // ========================================================================

    #[test]
    fn test_render_simple_root_html_lists_anchors_for_known_packages() {
        let packages = vec![
            "flask".to_string(),
            "numpy".to_string(),
            "requests".to_string(),
        ];
        let html = PypiHandler::render_simple_root_html("pypi-remote", &packages);

        assert!(html.contains("<h1>Simple Index</h1>"));
        // One anchor per project, pointing at the per-project simple index.
        assert_eq!(html.matches("<a href=").count(), 3);
        assert!(html.contains("<a href=\"/pypi/pypi-remote/simple/flask/\">flask</a>"));
        assert!(html.contains("<a href=\"/pypi/pypi-remote/simple/numpy/\">numpy</a>"));
        assert!(html.contains("<a href=\"/pypi/pypi-remote/simple/requests/\">requests</a>"));
    }

    #[test]
    fn test_render_simple_root_html_empty_has_no_anchors() {
        let html = PypiHandler::render_simple_root_html("pypi-local", &[]);
        assert!(html.contains("<h1>Simple Index</h1>"));
        assert!(!html.contains("<a href="));
    }

    #[test]
    fn test_render_simple_root_html_escapes_inputs() {
        // Defense-in-depth: a stray `<` in either field must be escaped.
        let packages = vec!["a<b".to_string()];
        let html = PypiHandler::render_simple_root_html("re\"po", &packages);
        assert!(!html.contains("a<b"));
        assert!(html.contains("a&lt;b"));
        assert!(html.contains("re&quot;po"));
    }

    // ========================================================================
    // normalize_name tests
    // ========================================================================

    #[test]
    fn test_normalize_name() {
        assert_eq!(PypiHandler::normalize_name("My_Package"), "my-package");
        assert_eq!(PypiHandler::normalize_name("some.package"), "some-package");
        assert_eq!(PypiHandler::normalize_name("Package__Name"), "package-name");
    }

    #[test]
    fn test_normalize_name_empty() {
        assert_eq!(PypiHandler::normalize_name(""), "");
    }

    #[test]
    fn test_normalize_name_already_normalized() {
        assert_eq!(PypiHandler::normalize_name("requests"), "requests");
        assert_eq!(PypiHandler::normalize_name("my-package"), "my-package");
    }

    #[test]
    fn test_normalize_name_uppercase() {
        assert_eq!(PypiHandler::normalize_name("REQUESTS"), "requests");
        assert_eq!(PypiHandler::normalize_name("Flask"), "flask");
    }

    #[test]
    fn test_normalize_name_mixed_separators() {
        assert_eq!(
            PypiHandler::normalize_name("My.Package_Name"),
            "my-package-name"
        );
        assert_eq!(PypiHandler::normalize_name("a__b..c--d"), "a-b-c-d");
    }

    #[test]
    fn test_normalize_name_leading_separator() {
        // Leading non-alphanumeric characters are dropped (last_was_separator starts true)
        assert_eq!(PypiHandler::normalize_name("_package"), "package");
        assert_eq!(PypiHandler::normalize_name(".package"), "package");
    }

    #[test]
    fn test_normalize_name_trailing_separator() {
        assert_eq!(PypiHandler::normalize_name("package_"), "package");
        assert_eq!(PypiHandler::normalize_name("package."), "package");
    }

    #[test]
    fn test_normalize_name_only_separators() {
        assert_eq!(PypiHandler::normalize_name("___"), "");
        assert_eq!(PypiHandler::normalize_name("..."), "");
    }

    #[test]
    fn test_normalize_name_single_char() {
        assert_eq!(PypiHandler::normalize_name("a"), "a");
        assert_eq!(PypiHandler::normalize_name("Z"), "z");
    }

    #[test]
    fn test_normalize_name_digits() {
        assert_eq!(PypiHandler::normalize_name("package2"), "package2");
        assert_eq!(PypiHandler::normalize_name("3to2"), "3to2");
    }

    // ========================================================================
    // parse_filename tests (wheel, sdist, zip)
    // ========================================================================

    #[test]
    fn test_parse_wheel_filename() {
        let info = PypiHandler::parse_filename("requests-2.28.0-py3-none-any.whl").unwrap();
        assert_eq!(info.name, Some("requests".to_string()));
        assert_eq!(info.version, Some("2.28.0".to_string()));
        assert_eq!(
            info.filename,
            Some("requests-2.28.0-py3-none-any.whl".to_string())
        );
        assert!(!info.is_simple_index);
        assert!(!info.is_package_index);
    }

    #[test]
    fn test_parse_wheel_filename_with_build_tag() {
        // PEP 427: {dist}-{version}(-{build})?-{python}-{abi}-{platform}.whl
        // 6 parts means there is a build tag
        let info =
            PypiHandler::parse_filename("package-1.0.0-1-cp39-cp39-manylinux1_x86_64.whl").unwrap();
        assert_eq!(info.name, Some("package".to_string()));
        assert_eq!(info.version, Some("1.0.0".to_string()));
    }

    #[test]
    fn test_parse_wheel_filename_too_few_parts() {
        // Less than 5 parts (after removing .whl) should fail
        let result = PypiHandler::parse_filename("invalid-name.whl");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_wheel_filename_normalized_name() {
        let info = PypiHandler::parse_filename("My_Package-1.0.0-py3-none-any.whl").unwrap();
        assert_eq!(info.name, Some("my-package".to_string()));
    }

    #[test]
    fn test_parse_sdist_filename() {
        let info = PypiHandler::parse_filename("requests-2.28.0.tar.gz").unwrap();
        assert_eq!(info.name, Some("requests".to_string()));
        assert_eq!(info.version, Some("2.28.0".to_string()));
        assert_eq!(info.filename, Some("requests-2.28.0.tar.gz".to_string()));
    }

    #[test]
    fn test_parse_sdist_filename_with_hyphens_in_name() {
        // rsplitn(2, '-') splits on the LAST hyphen, so name can contain hyphens
        let info = PypiHandler::parse_filename("my-package-1.0.0.tar.gz").unwrap();
        assert_eq!(info.name, Some("my-package".to_string()));
        assert_eq!(info.version, Some("1.0.0".to_string()));
    }

    #[test]
    fn test_parse_sdist_filename_no_version_separator() {
        // No hyphen after removing .tar.gz means rsplitn returns only 1 part
        let result = PypiHandler::parse_filename("package.tar.gz");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_zip_filename() {
        let info = PypiHandler::parse_filename("requests-2.28.0.zip").unwrap();
        assert_eq!(info.name, Some("requests".to_string()));
        assert_eq!(info.version, Some("2.28.0".to_string()));
        assert_eq!(info.filename, Some("requests-2.28.0.zip".to_string()));
    }

    #[test]
    fn test_parse_zip_filename_no_version() {
        let result = PypiHandler::parse_filename("package.zip");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_filename_unknown_format() {
        let result = PypiHandler::parse_filename("package-1.0.0.egg");
        assert!(result.is_err());
        let err_msg = format!("{}", result.unwrap_err());
        assert!(err_msg.contains("Unknown Python package format"));
    }

    // ========================================================================
    // parse_path tests
    // ========================================================================

    #[test]
    fn test_parse_simple_path() {
        let info = PypiHandler::parse_path("simple/requests/").unwrap();
        assert_eq!(info.name, Some("requests".to_string()));
        assert!(info.is_package_index);
        assert!(!info.is_simple_index);
    }

    #[test]
    fn test_parse_root_index() {
        let info = PypiHandler::parse_path("simple/").unwrap();
        assert!(info.is_simple_index);
        assert!(info.name.is_none());
    }

    #[test]
    fn test_parse_root_index_without_trailing_slash() {
        let info = PypiHandler::parse_path("simple").unwrap();
        assert!(info.is_simple_index);
        assert!(info.name.is_none());
    }

    #[test]
    fn test_parse_path_leading_slash() {
        let info = PypiHandler::parse_path("/simple/requests/").unwrap();
        assert_eq!(info.name, Some("requests".to_string()));
        assert!(info.is_package_index);
    }

    #[test]
    fn test_parse_path_simple_package_without_trailing_slash() {
        let info = PypiHandler::parse_path("simple/requests").unwrap();
        assert_eq!(info.name, Some("requests".to_string()));
        assert!(info.is_package_index);
    }

    #[test]
    fn test_parse_path_simple_package_normalized() {
        let info = PypiHandler::parse_path("simple/My_Package/").unwrap();
        assert_eq!(info.name, Some("my-package".to_string()));
        assert!(info.is_package_index);
    }

    #[test]
    fn test_parse_path_packages_format() {
        let info =
            PypiHandler::parse_path("packages/requests/2.28.0/requests-2.28.0.tar.gz").unwrap();
        assert_eq!(info.name, Some("requests".to_string()));
        assert_eq!(info.version, Some("2.28.0".to_string()));
        assert_eq!(info.filename, Some("requests-2.28.0.tar.gz".to_string()));
        assert!(!info.is_simple_index);
        assert!(!info.is_package_index);
    }

    #[test]
    fn test_parse_path_packages_normalized_name() {
        let info =
            PypiHandler::parse_path("packages/My_Package/1.0.0/My_Package-1.0.0.tar.gz").unwrap();
        assert_eq!(info.name, Some("my-package".to_string()));
    }

    #[test]
    fn test_parse_path_packages_too_few_parts() {
        // packages/ with less than 3 parts after the prefix should fallback
        // "packages/requests/2.28.0" has only 2 parts, no filename
        // This doesn't end with .whl/.tar.gz/.zip so it should error
        let result = PypiHandler::parse_path("packages/requests");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_path_direct_wheel() {
        let info = PypiHandler::parse_path("requests-2.28.0-py3-none-any.whl").unwrap();
        assert_eq!(info.name, Some("requests".to_string()));
        assert_eq!(info.version, Some("2.28.0".to_string()));
    }

    #[test]
    fn test_parse_path_direct_sdist() {
        let info = PypiHandler::parse_path("requests-2.28.0.tar.gz").unwrap();
        assert_eq!(info.name, Some("requests".to_string()));
        assert_eq!(info.version, Some("2.28.0".to_string()));
    }

    #[test]
    fn test_parse_path_direct_zip() {
        let info = PypiHandler::parse_path("requests-2.28.0.zip").unwrap();
        assert_eq!(info.name, Some("requests".to_string()));
        assert_eq!(info.version, Some("2.28.0".to_string()));
    }

    #[test]
    fn test_parse_path_nested_wheel() {
        let info =
            PypiHandler::parse_path("some/nested/path/requests-2.28.0-py3-none-any.whl").unwrap();
        assert_eq!(info.name, Some("requests".to_string()));
    }

    #[test]
    fn test_parse_path_invalid() {
        let result = PypiHandler::parse_path("invalid/path/no/extension");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_path_empty_simple_subpath() {
        // "simple/" with nothing after it returns root index
        let info = PypiHandler::parse_path("simple/").unwrap();
        assert!(info.is_simple_index);
    }

    // ========================================================================
    // parse_pkg_info tests
    // ========================================================================

    #[test]
    fn pkg_info_license_expression_precedes_legacy_license() {
        for headers in [
            "License-Expression: BSD-3-Clause",
            "License: UNKNOWN\nLicense-Expression: BSD-3-Clause",
            "License-Expression: BSD-3-Clause\nLicense: UNKNOWN",
        ] {
            let info = PypiHandler::parse_pkg_info(&format!("Name: sample\n{headers}\n")).unwrap();
            assert_eq!(info.license.as_deref(), Some("BSD-3-Clause"));
        }
    }

    #[test]
    fn test_parse_pkg_info() {
        let content = r#"Metadata-Version: 2.1
Name: requests
Version: 2.28.0
Summary: Python HTTP for Humans.
Author: Kenneth Reitz
License: Apache 2.0
Requires-Python: >=3.7
Classifier: Development Status :: 5 - Production/Stable
Classifier: Intended Audience :: Developers
Requires-Dist: charset_normalizer (<3,>=2)
Requires-Dist: idna (<4,>=2.5)
"#;
        let info = PypiHandler::parse_pkg_info(content).unwrap();
        assert_eq!(info.name, "requests");
        assert_eq!(info.version, "2.28.0");
        assert_eq!(info.summary, Some("Python HTTP for Humans.".to_string()));
        assert_eq!(info.requires_python, Some(">=3.7".to_string()));
        assert_eq!(info.classifiers.as_ref().map(|c| c.len()), Some(2));
        assert_eq!(info.requires_dist.as_ref().map(|d| d.len()), Some(2));
    }

    #[test]
    fn test_parse_pkg_info_description_does_not_replace_fields() {
        for gap in ["\n", "Name: other\nVersion: 9\n\n", "\r\n"] {
            let content =
                format!("Name: real\nVersion: 1.0\n{gap}# Example\n\nname: CI\nversion: \"3\"\n");
            let info = PypiHandler::parse_pkg_info(&content).unwrap();
            assert_eq!((info.name.as_str(), info.version.as_str()), ("real", "1.0"));
        }
    }

    #[test]
    fn test_parse_pkg_info_missing_name() {
        let content = "Version: 1.0.0\nSummary: No name\n";
        let result = PypiHandler::parse_pkg_info(content);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_pkg_info_empty() {
        let result = PypiHandler::parse_pkg_info("");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_pkg_info_all_fields() {
        let content = r#"Metadata-Version: 2.1
Name: my-package
Version: 1.0.0
Summary: A test package
Description: Long description here
Description-Content-Type: text/markdown
Keywords: test,package,rust
Home-Page: https://example.com
Download-URL: https://example.com/download
Author: John Doe
Author-Email: john@example.com
Maintainer: Jane Smith
Maintainer-Email: jane@example.com
License: MIT
Platform: linux
Platform: win32
Requires-Python: >=3.8
Provides-Extra: dev
Provides-Extra: test
Project-URL: Homepage, https://example.com
Project-URL: Documentation, https://docs.example.com
"#;
        let info = PypiHandler::parse_pkg_info(content).unwrap();
        assert_eq!(info.metadata_version, Some("2.1".to_string()));
        assert_eq!(info.name, "my-package");
        assert_eq!(info.version, "1.0.0");
        assert_eq!(info.summary, Some("A test package".to_string()));
        assert_eq!(info.description, Some("Long description here".to_string()));
        assert_eq!(
            info.description_content_type,
            Some("text/markdown".to_string())
        );
        assert_eq!(
            info.keywords,
            Some(vec![
                "test".to_string(),
                "package".to_string(),
                "rust".to_string()
            ])
        );
        assert_eq!(info.home_page, Some("https://example.com".to_string()));
        assert_eq!(
            info.download_url,
            Some("https://example.com/download".to_string())
        );
        assert_eq!(info.author, Some("John Doe".to_string()));
        assert_eq!(info.author_email, Some("john@example.com".to_string()));
        assert_eq!(info.maintainer, Some("Jane Smith".to_string()));
        assert_eq!(info.maintainer_email, Some("jane@example.com".to_string()));
        assert_eq!(info.license, Some("MIT".to_string()));
        assert_eq!(
            info.platforms,
            Some(vec!["linux".to_string(), "win32".to_string()])
        );
        assert_eq!(info.requires_python, Some(">=3.8".to_string()));
        assert_eq!(
            info.provides_extra,
            Some(vec!["dev".to_string(), "test".to_string()])
        );
        let urls = info.project_urls.unwrap();
        assert_eq!(urls.len(), 2);
        assert_eq!(
            urls.get("Homepage"),
            Some(&"https://example.com".to_string())
        );
        assert_eq!(
            urls.get("Documentation"),
            Some(&"https://docs.example.com".to_string())
        );
    }

    #[test]
    fn test_parse_pkg_info_continuation_lines() {
        let content =
            "Name: test-pkg\nVersion: 1.0\nDescription: Line one\n  Line two\n  Line three\n";
        let info = PypiHandler::parse_pkg_info(content).unwrap();
        assert_eq!(info.name, "test-pkg");
        // Description should include continuation lines joined with newlines
        assert!(info
            .description
            .as_ref()
            .unwrap()
            .contains("Line one\nLine two\nLine three"));
    }

    #[test]
    fn test_parse_pkg_info_tab_continuation() {
        let content = "Name: test-pkg\nVersion: 1.0\nDescription: First\n\tSecond\n";
        let info = PypiHandler::parse_pkg_info(content).unwrap();
        assert!(info.description.as_ref().unwrap().contains("Second"));
    }

    #[test]
    fn test_parse_pkg_info_project_url_malformed() {
        // project-url without a comma separator: should not add to map
        let content = "Name: test\nVersion: 1.0\nProject-URL: no-comma-here\n";
        let info = PypiHandler::parse_pkg_info(content).unwrap();
        assert!(info.project_urls.is_none());
    }

    #[test]
    fn test_parse_pkg_info_unknown_fields_ignored() {
        let content = "Name: test\nVersion: 1.0\nX-Custom-Header: custom value\n";
        let info = PypiHandler::parse_pkg_info(content).unwrap();
        assert_eq!(info.name, "test");
    }

    #[test]
    fn test_parse_pkg_info_name_only() {
        let content = "Name: minimal\n";
        let info = PypiHandler::parse_pkg_info(content).unwrap();
        assert_eq!(info.name, "minimal");
        assert_eq!(info.version, "");
    }

    // ========================================================================
    // generate_simple_root_index tests
    // ========================================================================

    #[test]
    fn test_generate_simple_root_index_empty() {
        let html = generate_simple_root_index(&[]);
        assert!(html.contains("<h1>Simple Index</h1>"));
        assert!(html.contains("</body>"));
        assert!(!html.contains("<a href="));
    }

    #[test]
    fn test_generate_simple_root_index_with_packages() {
        let packages = vec!["requests".to_string(), "Flask".to_string()];
        let html = generate_simple_root_index(&packages);
        assert!(html.contains("<a href=\"/simple/requests/\">requests</a>"));
        assert!(html.contains("<a href=\"/simple/flask/\">Flask</a>"));
    }

    #[test]
    fn test_generate_simple_root_index_normalizes_names() {
        let packages = vec!["My_Package".to_string()];
        let html = generate_simple_root_index(&packages);
        assert!(html.contains("<a href=\"/simple/my-package/\">My_Package</a>"));
    }

    // ========================================================================
    // generate_simple_package_index tests
    // ========================================================================

    #[test]
    fn test_generate_simple_package_index_empty() {
        let html = generate_simple_package_index("requests", &[]);
        assert!(html.contains("<title>Links for requests</title>"));
        assert!(html.contains("<h1>Links for requests</h1>"));
        assert!(!html.contains("<a href="));
    }

    #[test]
    fn test_generate_simple_package_index_with_files() {
        let files = vec![(
            "requests-2.28.0.tar.gz".to_string(),
            "/packages/requests/2.28.0/requests-2.28.0.tar.gz".to_string(),
            None,
        )];
        let html = generate_simple_package_index("requests", &files);
        assert!(html.contains("requests-2.28.0.tar.gz</a>"));
        assert!(html.contains("href=\"/packages/requests/2.28.0/requests-2.28.0.tar.gz\""));
    }

    #[test]
    fn test_generate_simple_package_index_with_hash() {
        let files = vec![(
            "requests-2.28.0.tar.gz".to_string(),
            "/packages/requests/2.28.0/requests-2.28.0.tar.gz".to_string(),
            Some("abc123def456".to_string()),
        )];
        let html = generate_simple_package_index("requests", &files);
        assert!(html.contains("data-dist-info-metadata=\"sha256=abc123def456\""));
    }

    #[test]
    fn test_generate_simple_package_index_multiple_files() {
        let files = vec![
            ("pkg-1.0.tar.gz".to_string(), "/url1".to_string(), None),
            (
                "pkg-2.0.tar.gz".to_string(),
                "/url2".to_string(),
                Some("hash2".to_string()),
            ),
        ];
        let html = generate_simple_package_index("pkg", &files);
        assert!(html.contains("pkg-1.0.tar.gz</a>"));
        assert!(html.contains("pkg-2.0.tar.gz</a>"));
    }

    #[test]
    fn test_generate_simple_package_index_has_pypi_version() {
        let html = generate_simple_package_index("pkg", &[]);
        assert!(html.contains("pypi:repository-version"));
        assert!(html.contains("content=\"1.0\""));
    }

    // ========================================================================
    // PypiHandler::new / Default tests
    // ========================================================================

    #[test]
    fn test_pypi_handler_new() {
        let _handler = PypiHandler::new();
    }

    #[test]
    fn test_pypi_handler_default() {
        let _handler = PypiHandler;
    }

    #[test]
    fn test_version_from_filename_wheel() {
        assert_eq!(
            PypiHandler::version_from_filename("celery_message_consumer-1.1.1-py3-none-any.whl"),
            Some("1.1.1".to_string())
        );
    }

    #[test]
    fn test_version_from_filename_sdist() {
        assert_eq!(
            PypiHandler::version_from_filename("celery-message-consumer-1.1.1.tar.gz"),
            Some("1.1.1".to_string())
        );
    }

    #[test]
    fn test_version_from_filename_sdist_zip() {
        assert_eq!(
            PypiHandler::version_from_filename("my-pkg-2.0.0.zip"),
            Some("2.0.0".to_string())
        );
    }

    #[test]
    fn test_version_from_filename_strips_pep658_metadata() {
        assert_eq!(
            PypiHandler::version_from_filename("foo-3.4.0-py3-none-any.whl.metadata"),
            Some("3.4.0".to_string())
        );
        assert_eq!(
            PypiHandler::version_from_filename("foo-3.4.0.tar.gz.metadata"),
            Some("3.4.0".to_string())
        );
    }

    #[test]
    fn test_version_from_filename_unparseable_returns_none() {
        assert_eq!(PypiHandler::version_from_filename("not-a-package"), None);
        assert_eq!(PypiHandler::version_from_filename(""), None);
    }

    // ========================================================================
    // canonical_version tests: two PEP 440-equal versions must canonicalize to
    // the same string so the shadowing guard cannot be bypassed by a release
    // form difference, and cannot 404 a locally-owned version.
    // ========================================================================

    fn canon(v: &str) -> String {
        PypiHandler::canonical_version(v).unwrap_or_else(|| panic!("unparseable: {v}"))
    }

    #[test]
    fn test_canonical_version_release_padding() {
        // 1.0 == 1.0.0 == 1.0.0.0 (trailing-zero release segments).
        assert_eq!(canon("1.0"), canon("1.0.0"));
        assert_eq!(canon("1.0"), canon("1.0.0.0"));
        assert_ne!(canon("1.0"), canon("1.0.1"));
    }

    #[test]
    fn test_canonical_version_leading_zeros_and_v_prefix() {
        assert_eq!(canon("1.01"), canon("1.1"));
        assert_eq!(canon("v1.2.3"), canon("1.2.3"));
    }

    #[test]
    fn test_canonical_version_local_with_plus() {
        // Metadata-form local versions keep the `+` and `.`/`-` separators;
        // within the local segment those separators normalise equal.
        assert_eq!(canon("1.0+abc.def"), canon("1.0+abc-def"));
        assert_eq!(canon("1.0+abc.def"), canon("1.0+abc_def"));
        assert_eq!(canon("1.0+ubuntu-1"), canon("1.0+ubuntu.1"));
        // Local segment still distinguishes different builds.
        assert_ne!(canon("1.0+abc"), canon("1.0+xyz"));
        // Local present vs absent are distinct.
        assert_ne!(canon("1.0"), canon("1.0+abc"));
    }

    #[test]
    fn test_canonical_version_filename_escaped_local_is_unparseable() {
        // A PEP 427 wheel filename escapes the local segment and DROPS the `+`,
        // so `version_from_filename` yields e.g. `1.2.3_gitsha` (no `+`). That
        // form is not recognisably PEP 440, so canonicalization returns None and
        // the guard must fall back to name-only suppression (fail-safe), rather
        // than mistakenly comparing-and-allowing fan-out. See the guard's
        // requested_canon None branch in proxy_helpers.
        assert_eq!(PypiHandler::canonical_version("1.2.3_gitsha"), None);
        assert_eq!(PypiHandler::canonical_version("1.0_abc_def"), None);
    }

    #[test]
    fn test_canonical_version_post() {
        // .post1 spellings and the implicit `1.0-1` post form agree.
        assert_eq!(canon("1.0.post1"), canon("1.0-post1"));
        assert_eq!(canon("1.0.post1"), canon("1.0-1"));
        assert_eq!(canon("1.0.post1"), canon("1.0.rev1"));
        assert_ne!(canon("1.0"), canon("1.0.post1"));
    }

    #[test]
    fn test_canonical_version_epoch() {
        // Epoch dominates: 1!2.0 is not 2.0, and 1!2.0 == 1!2.0.0.
        assert_ne!(canon("1!2.0"), canon("2.0"));
        assert_eq!(canon("1!2.0"), canon("1!2.0.0"));
        // Default epoch is 0.
        assert_eq!(canon("2.0"), canon("0!2.0"));
    }

    #[test]
    fn test_canonical_version_pre_release_spellings() {
        assert_eq!(canon("1.0a1"), canon("1.0-alpha-1"));
        assert_eq!(canon("1.0b2"), canon("1.0beta2"));
        assert_eq!(canon("1.0rc1"), canon("1.0-c-1"));
        assert_eq!(canon("1.0rc1"), canon("1.0preview1"));
        assert_ne!(canon("1.0a1"), canon("1.0b1"));
        assert_ne!(canon("1.0a1"), canon("1.0"));
    }

    #[test]
    fn test_canonical_version_dev() {
        assert_eq!(canon("1.0.dev1"), canon("1.0-dev-1"));
        assert_ne!(canon("1.0.dev1"), canon("1.0"));
    }

    #[test]
    fn test_canonical_version_unparseable_returns_none() {
        assert_eq!(PypiHandler::canonical_version(""), None);
        assert_eq!(PypiHandler::canonical_version("not a version"), None);
        assert_eq!(PypiHandler::canonical_version("1.0!@#"), None);
    }

    // ========================================================================
    // pep440_sort_key tests (#3106): ordering, as distinct from equality. The
    // vectors come from the PEP 440 spec's own ordering examples via the
    // conformance corpus (pypa/packaging).
    // ========================================================================

    fn key(v: &str) -> Pep440Key {
        PypiHandler::pep440_sort_key(v).unwrap_or_else(|| panic!("unparseable: {v}"))
    }

    /// Assert that `versions` is given in strictly ascending PEP 440 order.
    fn assert_ascending(versions: &[&str]) {
        for pair in versions.windows(2) {
            let (lo, hi) = (pair[0], pair[1]);
            assert!(
                key(lo) < key(hi),
                "expected {lo} < {hi}, but sort keys ordered them otherwise"
            );
        }
    }

    #[test]
    fn test_pep440_sort_key_numeric_release_not_lexicographic() {
        // The #3106 bug in one line: lexicographically "1.10" < "1.9".
        assert!(key("1.9") < key("1.10"));
        assert_ascending(&["1.0", "1.9", "1.10", "1.11", "2.0", "10.0"]);
    }

    #[test]
    fn test_pep440_sort_key_release_padding_is_equal() {
        assert_eq!(key("1.0"), key("1.0.0"));
        assert_eq!(key("1"), key("1.0.0.0"));
    }

    #[test]
    fn test_pep440_sort_key_pre_post_dev_ordering() {
        // PEP 440: dev < alpha < beta < rc < final < post.
        assert_ascending(&[
            "1.0.dev1",
            "1.0a1",
            "1.0a2",
            "1.0b1",
            "1.0rc1",
            "1.0",
            "1.0.post1",
            "1.0.post2",
        ]);
    }

    #[test]
    fn test_pep440_sort_key_dev_of_prerelease_sorts_before_it() {
        // `1.0a1.dev1` is a dev build *of* the alpha, so it precedes it, but
        // still follows the plain `1.0.dev1` of the release itself.
        assert_ascending(&["1.0.dev1", "1.0a1.dev1", "1.0a1", "1.0"]);
    }

    #[test]
    fn test_pep440_sort_key_epoch_dominates_release() {
        // An epoch bump outranks any release number.
        assert!(key("1!1.0") > key("999.0"));
        assert_ascending(&["1.0", "2.0", "1!0.1", "2!0.1"]);
    }

    #[test]
    fn test_pep440_sort_key_local_sorts_after_public() {
        // A local version qualifies — and sorts after — its public version.
        assert_ascending(&["1.0", "1.0+abc", "1.0+abc.1", "1.0+abc.2"]);
        // Alphabetic local segments sort before numeric ones.
        assert!(key("1.0+abc") < key("1.0+1"));
    }

    #[test]
    fn test_pep440_sort_key_unparseable_returns_none() {
        assert_eq!(PypiHandler::pep440_sort_key(""), None);
        assert_eq!(PypiHandler::pep440_sort_key("not a version"), None);
        // Invalid locals are rejected by the shared parser (#3111), so they
        // have no ordering position either.
        assert_eq!(PypiHandler::pep440_sort_key("1.0+"), None);
    }

    #[test]
    fn test_pep440_sort_key_agrees_with_canonical_version_on_equality() {
        // The two keys are derived from one parse, so versions PEP 440 calls
        // equal must be equal under BOTH. This is the invariant that stops the
        // equality key and the ordering key from drifting apart.
        for (a, b) in [
            ("1.0", "1.0.0"),
            ("1.0a1", "1.0-alpha-1"),
            ("1.0.post1", "1.0-1"),
            ("v1.0", "1.0"),
            ("1.0+abc.def", "1.0+abc-def"),
        ] {
            assert_eq!(canon(a), canon(b), "canonical_version disagreed on {a}/{b}");
            assert_eq!(key(a), key(b), "pep440_sort_key disagreed on {a}/{b}");
        }
    }

    // ========================================================================
    // #3672: `tar` inflates GNU LongName (`L`) / LongLink (`K`) / PAX (`x`)
    // extension records inside `entries().next()`, before any per-entry bound
    // can run, so the ingest budget has to wrap the decoded stream itself.
    // Fixtures go through the `tar::Header` API because `tar::Builder` never
    // emits an extension record on request.
    // ========================================================================

    /// Write one tar member: a header declaring `size` bytes of `kind`, then
    /// `prefix` padded out with `b'a'` to `size`, then block padding. The body
    /// is streamed so a record declaring hundreds of MiB costs no memory to
    /// build.
    pub(crate) fn write_member(
        out: &mut impl std::io::Write,
        name: &str,
        kind: tar::EntryType,
        prefix: &[u8],
        size: u64,
    ) {
        let mut header = tar::Header::new_gnu();
        header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
        header.set_entry_type(kind);
        header.set_mode(0o644);
        header.set_size(size);
        header.set_cksum();
        out.write_all(header.as_bytes()).unwrap();
        out.write_all(prefix).unwrap();
        let fill = [b'a'; 64 * 1024];
        let mut remaining = size - prefix.len() as u64;
        while remaining > 0 {
            let n = remaining.min(fill.len() as u64) as usize;
            out.write_all(&fill[..n]).unwrap();
            remaining -= n as u64;
        }
        out.write_all(&vec![0u8; (512 - (size % 512) as usize) % 512])
            .unwrap();
    }

    /// A gzip'd tar whose first member is an extension record of `kind`
    /// declaring `size` bytes, followed by the regular file `target`.
    pub(crate) fn extension_record_tgz(
        kind: tar::EntryType,
        size: u64,
        target: (&str, &[u8]),
        level: flate2::Compression,
    ) -> Vec<u8> {
        use std::io::Write;
        let (name, prefix) = match kind {
            // `<len> <key>=<value>\n`: the value is the fill and is never
            // reached, so only the length/key prefix has to be well-formed.
            tar::EntryType::XHeader => ("PaxHeader/x", format!("{size} comment=").into_bytes()),
            tar::EntryType::GNULongLink => ("././@LongLink", Vec::new()),
            _ => ("././@LongName", Vec::new()),
        };
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), level);
        write_member(&mut gz, name, kind, &prefix, size);
        write_member(
            &mut gz,
            target.0,
            tar::EntryType::Regular,
            target.1,
            target.1.len() as u64,
        );
        gz.write_all(&[0u8; 1024]).unwrap();
        gz.finish().unwrap()
    }

    /// A gzip'd tar of regular files built with `tar::Builder`, which writes a
    /// *legitimate* GNU LongName record for any path over 100 characters.
    pub(crate) fn build_tgz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            for (path, body) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(body.len() as u64);
                header.set_mode(0o644);
                header.set_cksum();
                builder.append_data(&mut header, path, *body).unwrap();
            }
            builder.finish().unwrap();
        }
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_buf).unwrap();
        gz.finish().unwrap()
    }

    /// A record just past the shared ingest budget: enough to trip it, small
    /// enough that a build which does *not* bound the reader still finishes.
    pub(crate) fn over_budget() -> u64 {
        crate::util::bounded_archive::max_ingest_decompressed_bytes() + 1024 * 1024
    }

    fn assert_budget_refused(label: &str, err: AppError) {
        match err {
            AppError::Validation(msg) => assert_eq!(
                msg, SDIST_DECOMPRESSION_BUDGET_MSG,
                "{label}: unexpected error: {msg}"
            ),
            other => panic!("{label}: expected Validation error, got {other:?}"),
        }
    }

    /// Counts the bytes pulled from the underlying stream, to prove the record
    /// was refused *before* being read rather than read and rejected after.
    struct CountingReader<R> {
        inner: R,
        read: std::rc::Rc<std::cell::Cell<u64>>,
    }

    impl<R: Read> Read for CountingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.read.set(self.read.get() + n as u64);
            Ok(n)
        }
    }

    pub(crate) const PKG_INFO: &[u8] = b"Metadata-Version: 2.1\nName: pkg\nVersion: 1.0\n";

    /// #3672: an sdist whose extension record declares more than the ingest
    /// budget is refused at the budget — the placement #3526 / #3662 gave the
    /// backup restore and the scanner — instead of being inflated in full
    /// before the `PKG-INFO` cap ever runs. Reachable unauthenticated-by-size
    /// from `pypi::upload` via `validate_upload_file`.
    #[test]
    fn test_extract_sdist_extension_record_bounded_3672() {
        let size = over_budget();
        for kind in [
            tar::EntryType::GNULongName,
            tar::EntryType::GNULongLink,
            tar::EntryType::XHeader,
        ] {
            let sdist = extension_record_tgz(
                kind,
                size,
                ("pkg-1.0/PKG-INFO", PKG_INFO),
                flate2::Compression::fast(),
            );
            // The record compresses to a sliver of what it declares, so the
            // upload-size limit is no defence.
            assert!(
                (sdist.len() as u64) * 32 < size,
                "{kind:?}: {} bytes on the wire for a {size}-byte record",
                sdist.len()
            );
            let err = PypiHandler::extract_sdist_metadata_reader(&sdist[..]).unwrap_err();
            assert_budget_refused(&format!("{kind:?}"), err);
        }
    }

    /// The budget bounds the READER. Stored uncompressed (wire bytes == decoded
    /// bytes) so the counting reader can show the extractor pulls at most the
    /// budget plus the gzip decoder's read-ahead, not the declared size.
    #[test]
    fn test_extract_sdist_extension_record_not_inflated_3672() {
        let budget = crate::util::bounded_archive::max_ingest_decompressed_bytes();
        let size = budget + 16 * 1024 * 1024;
        let sdist = extension_record_tgz(
            tar::EntryType::GNULongName,
            size,
            ("pkg-1.0/PKG-INFO", PKG_INFO),
            flate2::Compression::none(),
        );
        let read = std::rc::Rc::new(std::cell::Cell::new(0u64));
        let err = PypiHandler::extract_sdist_metadata_reader(CountingReader {
            inner: &sdist[..],
            read: std::rc::Rc::clone(&read),
        })
        .unwrap_err();
        assert_budget_refused("GNU LongName", err);
        assert!(
            read.get() <= budget + 1024 * 1024,
            "read {} bytes of a {size}-byte record against a {budget}-byte budget; \
             the record was inflated",
            read.get()
        );
    }

    /// The upload gate passes an unparseable sdist through (nothing to
    /// contradict its declared identity) but must not pass a budget breach:
    /// that archive is a suspected bomb and would otherwise be stored.
    #[test]
    fn test_validate_upload_file_rejects_budget_breach_3672() {
        let bomb = extension_record_tgz(
            tar::EntryType::GNULongName,
            over_budget(),
            ("pkg-1.0/PKG-INFO", PKG_INFO),
            flate2::Compression::fast(),
        );
        let err = PypiHandler::validate_upload_file(
            "pkg",
            "1.0",
            "pkg-1.0.tar.gz",
            std::io::Cursor::new(bomb),
        )
        .unwrap_err();
        assert_budget_refused("upload gate", err);

        // Lenient path unchanged: a body that is not a tarball at all carries
        // no metadata and is passed through.
        PypiHandler::validate_upload_file(
            "pkg",
            "1.0",
            "pkg-1.0.tar.gz",
            std::io::Cursor::new(b"not a gzip stream".to_vec()),
        )
        .unwrap();
    }

    /// GHSA-wprr-wrrq-4m66: spellings of one release file share a key, and other
    /// files of the release do not.
    #[test]
    fn release_file_key_reads_spellings_as_one_file_7406() {
        let key = |file: &str| PypiHandler::release_file_key(file, "proj");
        for same in ["PROJ-6.0.tar.gz", "proj-06.0.tar.gz", "proj-6.0.0.tar.gz"] {
            assert_eq!(key("proj-6.0.tar.gz"), key(same), "{same}");
        }
        for other in [
            "proj-6.1.tar.gz",
            "proj-6.0.zip",
            "proj-6.0-py3-none-any.whl",
        ] {
            assert_ne!(key("proj-6.0.tar.gz"), key(other), "{other}");
        }
        assert_eq!(
            key("proj-6.0-py3-none-any.whl"),
            key("Proj-06.0-PY3-none-ANY.whl")
        );
        for other in [
            "proj-6.0-1-py3-none-any.whl",
            "proj-6.0-cp312-cp312-win_amd64.whl",
        ] {
            assert_ne!(key("proj-6.0-py3-none-any.whl"), key(other), "{other}");
        }
    }

    /// GHSA-wprr-wrrq-4m66: the file name has to spell the project and version of
    /// the upload. Versions outside PEP 440 and other extensions keep working.
    #[test]
    fn upload_filename_names_its_project_and_version_7406() {
        let check = PypiHandler::check_upload_filename;
        for (project, version, file) in [
            ("proj", "6.0", "proj-6.0-py3-none-any.whl"),
            ("proj", "6.0.0", "proj-6.0.tar.gz"),
            ("foo-bar", "1.0", "foo-bar-1.0.tar.gz"),
            ("foo-bar", "1.0", "foo.bar-1.0-1-py3-none-any.whl"),
            ("proj", "1.0+cu118", "proj-1.0_cu118-py3-none-any.whl"),
            ("proj", "1.0-5-gabc", "proj-1.0_5_gabc-py3-none-any.whl"),
            ("proj", "1.0-5-gabc", "proj-1.0-5-gabc.tar.gz"),
            ("proj", "banana", "proj-banana.zip"),
            ("proj", "6.0", "proj-6.0-py3.8.egg"),
        ] {
            assert!(check(project, version, file).is_ok(), "{file} as {version}");
        }
        for (project, version, file) in [
            ("proj", "6.0", "proj-6.1-py3-none-any.whl"),
            ("proj", "6.0", "other-6.0-py3-none-any.whl"),
            ("proj", "6.0", "pr-oj-6.0-py3-none-any.whl"),
            ("proj", "6.0", "whatever.whl"),
            ("proj", "6.0", "other-6.0.tar.gz"),
            ("proj", "6.0", "proj-6.1.zip"),
        ] {
            assert!(
                check(project, version, file).is_err(),
                "{file} as {version}"
            );
        }
    }

    /// Control: the budget bounds extension records, it does not reject them.
    /// A path over the 100-character ustar field is written as a GNU LongName
    /// by `tar::Builder`, and an ordinary sdist still parses.
    #[test]
    fn test_extract_sdist_long_path_parses_3672() {
        let long_dir = "a".repeat(120);
        let sdist = build_tgz(&[
            (&format!("pkg-1.0/{long_dir}/README"), b"readme"),
            ("pkg-1.0/PKG-INFO", PKG_INFO),
        ]);
        let info = PypiHandler::extract_sdist_metadata(&sdist).unwrap();
        assert_eq!(info.name, "pkg");
        assert_eq!(info.version, "1.0");
    }

    // -- agreement with pypa/packaging (PEP 440) ---------------------------------

    /// One line of `test_fixtures/reference/pep440.jsonl`.
    #[derive(serde::Deserialize)]
    struct Pep440Reference {
        version: String,
        valid: bool,
        normalized: Option<String>,
        prerelease: Option<bool>,
        rank: Option<u32>,
    }

    fn pep440_reference() -> Vec<Pep440Reference> {
        include_str!("../../test_fixtures/reference/pep440.jsonl")
            .lines()
            .skip(1) // provenance header
            .map(|line| serde_json::from_str(line).expect("fixture line parses"))
            .collect()
    }

    /// Everything `packaging` accepts, this parser accepts, orders the same
    /// way, equates exactly when `packaging` does, and classifies the same as
    /// a pre-release. Regenerate the fixture with
    /// `scripts/reference/gen_pep440_fixture.py`.
    #[test]
    fn pep440_reference_vectors() {
        let reference = pep440_reference();
        // The one documented difference: a number past `u64` is not parsed.
        let fits_u64 = |v: &str| {
            v.split(|c: char| !c.is_ascii_digit())
                .all(|run| run.trim_start_matches('0').len() < 20)
        };
        let valid: Vec<&Pep440Reference> = reference
            .iter()
            .filter(|r| r.valid && fits_u64(&r.version))
            .collect();
        assert!(valid.len() > 2000, "fixture loaded");
        for r in reference
            .iter()
            .filter(|r| r.valid && !fits_u64(&r.version))
        {
            assert_eq!(
                PypiHandler::canonical_version(&r.version),
                None,
                "{:?} has a number past u64 and must not be read as some other version",
                r.version
            );
        }

        let mut problems: Vec<String> = Vec::new();
        let mut keys = Vec::with_capacity(valid.len());
        let mut rejected = 0usize;
        for r in &valid {
            let key = PypiHandler::pep440_sort_key(&r.version);
            let canonical = PypiHandler::canonical_version(&r.version);
            if key.is_none() || canonical.is_none() {
                rejected += 1;
            }
            if (key.is_none() || canonical.is_none()) && rejected <= 6 {
                problems.push(format!(
                    "rejected: {:?} is valid PEP 440 (normalizes to {:?})",
                    r.version, r.normalized
                ));
            }
            if let Some(pre) = PypiHandler::is_prerelease(&r.version) {
                if Some(pre) != r.prerelease {
                    problems.push(format!(
                        "prerelease: {:?} is {:?} here, {:?} in packaging",
                        r.version, pre, r.prerelease
                    ));
                }
            }
            keys.push((key, canonical));
        }

        let mut order = 0usize;
        let mut equality = 0usize;
        for (i, a) in valid.iter().enumerate() {
            let (Some(ka), Some(ca)) = (&keys[i].0, &keys[i].1) else {
                continue;
            };
            for (j, b) in valid.iter().enumerate().skip(i + 1) {
                let (Some(kb), Some(cb)) = (&keys[j].0, &keys[j].1) else {
                    continue;
                };
                let expected = a.rank.cmp(&b.rank);
                if ka.cmp(kb) != expected {
                    order += 1;
                    if order <= 8 {
                        problems.push(format!(
                            "order: {:?} vs {:?} is {:?} here, {:?} in packaging",
                            a.version,
                            b.version,
                            ka.cmp(kb),
                            expected
                        ));
                    }
                }
                if (ca == cb) != (a.rank == b.rank) {
                    equality += 1;
                    if equality <= 8 {
                        problems.push(format!(
                            "equality: {:?} vs {:?} canonicalize to {:?} / {:?}, packaging says {}",
                            a.version,
                            b.version,
                            ca,
                            cb,
                            if a.rank == b.rank {
                                "equal"
                            } else {
                                "different"
                            }
                        ));
                    }
                }
            }
        }
        assert!(
            problems.is_empty(),
            "{} rejected, {} order and {} equality disagreements with packaging; first problems:\n{}",
            rejected,
            order,
            equality,
            problems
                .iter()
                .take(40)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    /// Nothing `packaging` rejects is read as a version: an invalid spelling
    /// must not stand in for a real version at an equality gate.
    #[test]
    fn pep440_strings_packaging_rejects_are_rejected() {
        let accepted: Vec<String> = pep440_reference()
            .iter()
            .filter(|r| !r.valid)
            .filter_map(|r| {
                PypiHandler::canonical_version(&r.version)
                    .map(|c| format!("{:?} -> {c}", r.version))
            })
            .collect();
        assert!(accepted.is_empty(), "accepted:\n{}", accepted.join("\n"));
    }
}

/// GHSA-3c26-mq3c-g9vc: the wheel upload gate opens the wheel behind the
/// entry ceiling, so a central directory over it is refused before it is
/// parsed, and a large but legitimate wheel still has its identity checked.
#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod zip_entry_cap_tests {
    use super::*;
    use crate::util::bounded_archive;
    use std::io::{Cursor, SeekFrom, Write};

    /// Past the wheel lookup's entry ceiling (1,000,000).
    const OVER_THE_WHEEL_CEILING: u64 = 2_000_000;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    /// Counts the bytes read through it, so a tail-only refusal can be told
    /// from a parse of the central directory.
    struct CountingReader<R> {
        inner: R,
        read: Arc<AtomicU64>,
    }
    impl<R: Read> Read for CountingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let n = self.inner.read(buf)?;
            self.read.fetch_add(n as u64, Ordering::Relaxed);
            Ok(n)
        }
    }
    impl<R: Seek> Seek for CountingReader<R> {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    /// A valid wheel: `filler` empty stored entries, then the root METADATA.
    fn wheel_with_entries(filler: u64) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for i in 0..filler {
            zip.start_file(format!("demo/f{i:05}"), opts).unwrap();
        }
        zip.start_file("demo-1.0.dist-info/METADATA", opts).unwrap();
        zip.write_all(b"Metadata-Version: 2.1\nName: demo\nVersion: 1.0\n")
            .unwrap();
        zip.finish().unwrap().into_inner()
    }

    /// ZIP64 end records declaring `entries`, with nothing before them: the
    /// declared count is all there is to refuse.
    fn zip64_end_records(entries: u64) -> Vec<u8> {
        let mut t = b"PK\x06\x06".to_vec();
        t.extend_from_slice(&44u64.to_le_bytes()); // record size
        t.extend_from_slice(&45u16.to_le_bytes()); // version made by
        t.extend_from_slice(&45u16.to_le_bytes()); // version needed
        t.extend_from_slice(&0u32.to_le_bytes()); // this disk
        t.extend_from_slice(&0u32.to_le_bytes()); // disk with central dir
        t.extend_from_slice(&entries.to_le_bytes()); // entries on this disk
        t.extend_from_slice(&entries.to_le_bytes()); // total entries
        t.extend_from_slice(&0u64.to_le_bytes()); // central dir size
        t.extend_from_slice(&0u64.to_le_bytes()); // central dir offset
        t.extend_from_slice(b"PK\x06\x07");
        t.extend_from_slice(&0u32.to_le_bytes()); // disk with ZIP64 EOCD
        t.extend_from_slice(&0u64.to_le_bytes()); // ZIP64 EOCD offset
        t.extend_from_slice(&1u32.to_le_bytes()); // total disks
        t.extend_from_slice(b"PK\x05\x06");
        t.extend_from_slice(&0u16.to_le_bytes());
        t.extend_from_slice(&0u16.to_le_bytes());
        t.extend_from_slice(&u16::MAX.to_le_bytes());
        t.extend_from_slice(&u16::MAX.to_le_bytes());
        t.extend_from_slice(&u32::MAX.to_le_bytes());
        t.extend_from_slice(&u32::MAX.to_le_bytes());
        t.extend_from_slice(&0u16.to_le_bytes());
        t
    }

    /// A wheel whose central directory declares more entries than the
    /// upload gate's ceiling is refused by the gate, from the tail alone,
    /// instead of being passed through as "no metadata".
    #[test]
    fn wheel_upload_gate_refuses_a_directory_over_the_entry_ceiling() {
        let wheel = zip64_end_records(OVER_THE_WHEEL_CEILING);
        let read = Arc::new(AtomicU64::new(0));
        let gate = PypiHandler::validate_upload_file(
            "demo",
            "1.0",
            "demo-1.0-py3-none-any.whl",
            CountingReader {
                inner: Cursor::new(&wheel),
                read: read.clone(),
            },
        );
        println!(
            "validate_upload_file(.whl declaring {} entries) -> {:?} after reading {} bytes",
            OVER_THE_WHEEL_CEILING,
            gate.as_ref()
                .map(|o| o.as_ref().map(|p| (&p.name, &p.version))),
            read.load(Ordering::Relaxed)
        );
        assert!(
            matches!(&gate, Err(AppError::Validation(m)) if m.contains("too many entries")),
            "the gate refuses an over-ceiling wheel: {:?}",
            gate.as_ref()
                .map(|o| o.as_ref().map(|p| (&p.name, &p.version)))
        );
        let direct = PypiHandler::extract_wheel_metadata(&wheel);
        assert!(
            matches!(&direct, Err(AppError::Validation(m)) if m.contains("too many entries")),
            "{:?}",
            direct.as_ref().map(|p| (&p.name, &p.version))
        );
    }

    /// The upload gate's ceiling is the wheel METADATA lookup's (#3886), not
    /// the shared ingest one, so a wheel just past the shared ceiling still
    /// has its declared identity checked.
    #[test]
    fn wheel_past_the_shared_ceiling_still_has_its_identity_checked() {
        let cap = bounded_archive::max_ingest_archive_entries();
        let wheel = wheel_with_entries(cap);
        assert_eq!(
            bounded_archive::declared_zip_entry_count(&mut Cursor::new(&wheel)),
            Some(cap + 1)
        );
        let gate = PypiHandler::validate_upload_file(
            "demo",
            "1.0",
            "demo-1.0-py3-none-any.whl",
            Cursor::new(&wheel),
        )
        .expect("the wheel validates");
        let info = gate.expect("its metadata was read");
        assert_eq!((info.name.as_str(), info.version.as_str()), ("demo", "1.0"));
        let mismatch = PypiHandler::validate_upload_file(
            "other",
            "1.0",
            "other-1.0-py3-none-any.whl",
            Cursor::new(&wheel),
        );
        assert!(mismatch.is_err(), "the identity is still enforced");
    }
}
