//! Maven format handler.
//!
//! Implements Maven 2 repository layout and metadata parsing.

use async_trait::async_trait;
use bytes::Bytes;
use quick_xml::de::from_str;
use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};
use crate::formats::FormatHandler;
use crate::models::repository::RepositoryFormat;

/// Maven format handler
pub struct MavenHandler;

impl MavenHandler {
    pub fn new() -> Self {
        Self
    }

    /// Parse Maven coordinates from path
    /// Path format: groupId/artifactId/version/artifactId-version[-classifier].extension
    pub fn parse_coordinates(path: &str) -> Result<MavenCoordinates> {
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();

        if parts.len() < 4 {
            return Err(AppError::Validation(
                "Invalid Maven path: expected groupId/artifactId/version/filename".to_string(),
            ));
        }

        let filename = parts[parts.len() - 1];
        let version = parts[parts.len() - 2];
        let artifact_id = parts[parts.len() - 3];
        let group_id = parts[..parts.len() - 3].join(".");

        // Parse filename to extract classifier and extension
        let (classifier, extension) = Self::parse_filename(filename, artifact_id, version)?;

        Ok(MavenCoordinates {
            group_id,
            artifact_id: artifact_id.to_string(),
            version: version.to_string(),
            classifier,
            extension,
        })
    }

    /// Parse filename to extract classifier and extension
    fn parse_filename(
        filename: &str,
        artifact_id: &str,
        version: &str,
    ) -> Result<(Option<String>, String)> {
        let expected_prefix = format!("{}-{}", artifact_id, version);

        // sbt cross-versioned plugins publish under a directory named after the
        // full cross-versioned artifact ID (e.g. `sbt-foo_2.12_1.0`) but write
        // filenames using only the short base name without the cross-version
        // suffix (e.g. `sbt-foo-2.0.4.jar`). Strip up to two trailing
        // `_segment` components where each segment looks like a version string
        // (contains `.` or starts with a digit) to derive the short base name.
        let looks_like_version =
            |s: &str| s.contains('.') || s.chars().next().is_some_and(|c| c.is_ascii_digit());
        let short_base: Option<&str> = artifact_id.rfind('_').and_then(|i| {
            if looks_like_version(&artifact_id[i + 1..]) {
                let after = &artifact_id[..i];
                Some(
                    after
                        .rfind('_')
                        .filter(|&j| looks_like_version(&after[j + 1..]))
                        .map_or(after, |j| &after[..j]),
                )
            } else {
                None
            }
        });

        // For SNAPSHOT versions, Maven resolves the filename to a timestamp like:
        // artifact-1.0.0-20260211.124623-1.jar instead of artifact-1.0.0-SNAPSHOT.jar
        // Accept either the exact version or the timestamp-resolved form.
        let base_version = version.strip_suffix("-SNAPSHOT");
        let snapshot_prefix = base_version.map(|bv| format!("{}-{}", artifact_id, bv));

        // Short-form prefixes for sbt plugins. `short_prefix` includes the full
        // version (e.g. `sbt-foo-2.0.4-SNAPSHOT`) so it matches exact-SNAPSHOT
        // filenames before `short_snapshot_prefix` can misparse `-SNAPSHOT` as a
        // classifier.
        let short_prefix = short_base.map(|sb| format!("{}-{}", sb, version));
        let short_snapshot_prefix = short_base
            .zip(base_version)
            .map(|(sb, bv)| format!("{}-{}", sb, bv));

        let is_metadata = |f: &str| {
            f == "maven-metadata.xml"
                || f.ends_with(".md5")
                || f.ends_with(".sha1")
                || f.ends_with(".sha256")
                || f.ends_with(".sha512")
        };
        let validation_err = || {
            Err(AppError::Validation(format!(
                "Invalid Maven filename: expected to start with {}",
                expected_prefix
            )))
        };

        // Try prefixes in priority order. `short_prefix` comes before
        // `short_snapshot_prefix` so the exact-SNAPSHOT short form is handled
        // before the timestamp branch can misparse `-SNAPSHOT` as a classifier.
        let remainder: &str = 'find: {
            if filename.starts_with(&expected_prefix) {
                break 'find &filename[expected_prefix.len()..];
            }
            if let Some(ref snap) = snapshot_prefix {
                if filename.starts_with(snap.as_str()) {
                    let rem = &filename[snap.len()..];
                    // Strip the timestamp-build suffix (-YYYYMMDD.HHMMSS-N) so
                    // classifier parsing works correctly on the remainder.
                    break 'find Self::strip_snapshot_timestamp(rem);
                }
            }
            if let Some(ref spfx) = short_prefix {
                if filename.starts_with(spfx.as_str()) {
                    break 'find &filename[spfx.len()..];
                }
            }
            if let Some(ref ssnap) = short_snapshot_prefix {
                if filename.starts_with(ssnap.as_str()) {
                    let rem = &filename[ssnap.len()..];
                    break 'find Self::strip_snapshot_timestamp(rem);
                }
            }
            if is_metadata(filename) {
                return Ok((None, filename.to_string()));
            }
            return validation_err();
        };

        if remainder.is_empty() {
            return Err(AppError::Validation(
                "Invalid Maven filename: missing extension".to_string(),
            ));
        }

        // Check for classifier: -classifier.ext
        //
        // Edge case: `artifact-version-.ext` has an empty classifier and is
        // not a valid Maven coordinate. Reject it via the trailing
        // `Err` branch below so callers (e.g. `is_maven_secondary_path` in
        // the virtual-repo fallback) don't treat it as a classifier
        // artifact and route it around its own SQL row. See #1399.
        if let Some(rest) = remainder.strip_prefix('-') {
            if let Some(dot_pos) = rest.rfind('.') {
                let classifier = &rest[..dot_pos];
                let extension = &rest[dot_pos + 1..];
                if !classifier.is_empty() {
                    return Ok((Some(classifier.to_string()), extension.to_string()));
                }
            }
        }

        // No classifier: .ext
        if let Some(ext) = remainder.strip_prefix('.') {
            return Ok((None, ext.to_string()));
        }

        Err(AppError::Validation(
            "Invalid Maven filename format".to_string(),
        ))
    }

    /// The path prefixes that every file of the release `path` belongs to
    /// starts with, or an empty list when `path` is not a file of one version
    /// (an artifact- or group-level `maven-metadata.xml`, a malformed path).
    ///
    /// A released version is its directory: `g/a/1.0/`. A SNAPSHOT directory
    /// holds many builds, so there the scope is the one build the file names:
    /// `g/a/1.0-SNAPSHOT/a-1.0-20260211.124623-1` (or `a-1.0-SNAPSHOT`)
    /// followed by `.` or `-`, which leaves the other builds out.
    pub fn release_file_prefixes(path: &str) -> Vec<String> {
        let Some((directory, filename)) = path.rsplit_once('/') else {
            return Vec::new();
        };
        let mut segments = directory.rsplit('/');
        let (Some(version), Some(artifact), Some(_group)) =
            (segments.next(), segments.next(), segments.next())
        else {
            return Vec::new();
        };
        if version.is_empty() || artifact.is_empty() {
            return Vec::new();
        }
        // The filename carries its version, which is what tells a version
        // directory from the artifact directory above it. It follows the
        // artifact id (`a-1.0.jar`); only the short sbt form
        // (`sbt-a-1.0.jar`) has to be searched for.
        let base = version.strip_suffix("-SNAPSHOT").unwrap_or(version);
        let marker = format!("-{base}");
        let named = filename
            .strip_prefix(artifact)
            .and_then(|rest| rest.strip_prefix(marker.as_str()));
        let after_build = |remainder: &str| {
            let rest = if base.len() == version.len() {
                remainder
            } else {
                match remainder.strip_prefix("-SNAPSHOT") {
                    Some(rest) => rest,
                    None => Some(Self::strip_snapshot_timestamp(remainder))
                        .filter(|rest| rest.len() < remainder.len())?,
                }
            };
            rest.starts_with(['.', '-']).then_some(rest.len())
        };
        let Some(tail) = named.and_then(after_build).or_else(|| {
            filename
                .match_indices(marker.as_str())
                .find_map(|(at, _)| after_build(&filename[at + marker.len()..]))
        }) else {
            return Vec::new();
        };
        if base.len() == version.len() {
            return vec![format!("{directory}/")];
        }
        let build = &filename[..filename.len() - tail];
        vec![
            format!("{directory}/{build}."),
            format!("{directory}/{build}-"),
        ]
    }

    /// Strip a Maven SNAPSHOT timestamp-build suffix from a remainder string.
    ///
    /// Pattern: `-YYYYMMDD.HHMMSS-N` where N is one or more digits.
    ///
    /// Examples:
    /// - `"-20260314.155654-1.jar"` -> `".jar"`
    /// - `"-20260314.155654-1-sources.jar"` -> `"-sources.jar"`
    ///
    /// Returns the input unchanged if the pattern doesn't match.
    pub(crate) fn strip_snapshot_timestamp(remainder: &str) -> &str {
        let b = remainder.as_bytes();
        // Minimum: -YYYYMMDD.HHMMSS-N = 18 chars
        if b.len() < 18
            || b[0] != b'-'
            || !b[1..9].iter().all(u8::is_ascii_digit)
            || b[9] != b'.'
            || !b[10..16].iter().all(u8::is_ascii_digit)
            || b[16] != b'-'
        {
            return remainder;
        }
        // Skip past the build number digits after the second dash
        let end = b[17..]
            .iter()
            .position(|c| !c.is_ascii_digit())
            .map_or(b.len(), |p| 17 + p);
        if end == 17 {
            remainder
        } else {
            &remainder[end..]
        }
    }

    /// Check if this is a POM file
    pub fn is_pom(path: &str) -> bool {
        path.ends_with(".pom") || path.ends_with("/pom.xml")
    }

    /// Check if this is a metadata file
    pub fn is_metadata(path: &str) -> bool {
        path.ends_with("maven-metadata.xml")
    }

    /// Check if this is the repository prefix file (`.meta/prefixes.txt`).
    pub fn is_prefixes_file(path: &str) -> bool {
        path.trim_start_matches('/') == ".meta/prefixes.txt"
    }

    /// Render a Maven repository prefix file
    /// (https://maven.apache.org/resolver/remote-repository-filtering.html#the-prefixes-filter)
    /// from groupId path prefixes such as `/org/apache/maven`. Sorts and
    /// dedupes the input, then applies [`is_valid_prefix_line`] and the
    /// [`MAVEN_PREFIX_MAX_ENTRIES`] cap (#3382 review finding 5): upstream's
    /// `PrefixesSource.Parser` discards the ENTIRE file on the first line that
    /// violates its constraints (too long, non-ASCII, forbidden characters),
    /// so a single malformed groupId anywhere in the repo would otherwise
    /// silently disable filtering for the whole file. Dropping only the
    /// offending line(s) keeps the rest of the file in force, at the cost of
    /// Resolver denying that groupId's paths: the file is an allowlist.
    /// Nested entries are dropped last ([`drop_nested_prefixes`]).
    pub fn generate_prefixes_txt(mut group_paths: Vec<String>) -> String {
        group_paths.sort();
        group_paths.dedup();
        group_paths.retain(|p| is_valid_prefix_line(p));

        if group_paths.len() > MAVEN_PREFIX_MAX_ENTRIES {
            group_paths = group_paths
                .into_iter()
                .map(|p| collapse_prefix_depth(&p, 2))
                .collect();
            group_paths.sort();
            group_paths.dedup();
        }

        let mut out = String::from("## repository-prefixes/2.0\n");
        for p in drop_nested_prefixes(group_paths) {
            out.push_str(&p);
            out.push('\n');
        }
        out
    }

    /// Normalize a catalog `packages.name` for a Maven/Gradle artifact to the
    /// grouped `groupId:artifactId` form that hosted/virtual grouped listings
    /// key on (#2723).
    ///
    /// The dedicated Maven upload handler already records this form. The
    /// generic finalize/chunked write paths otherwise persist the bare
    /// artifactId (or filename), which splits a single component across
    /// multiple grouped rows. Falls back to `bare_name` when `path` is not a
    /// parseable Maven GAV layout, so non-Maven-shaped keys are left untouched.
    pub fn grouped_package_name(path: &str, bare_name: &str) -> String {
        match Self::parse_coordinates(path) {
            Ok(coords) => format!("{}:{}", coords.group_id, coords.artifact_id),
            Err(_) => bare_name.to_string(),
        }
    }

    /// Parse POM file
    pub fn parse_pom(content: &[u8]) -> Result<PomProject> {
        let content_str = std::str::from_utf8(content)
            .map_err(|e| AppError::Validation(format!("Invalid UTF-8 in POM: {}", e)))?;

        from_str(content_str).map_err(|e| AppError::Validation(format!("Invalid POM XML: {}", e)))
    }
}

impl Default for MavenHandler {
    fn default() -> Self {
        Self::new()
    }
}

/// Upstream `PrefixesSource.Parser`'s `MAX_LINE_LENGTH` (#3382 review finding
/// 5) — a line past this length invalidates the whole file.
const MAVEN_PREFIX_MAX_LINE_LEN: usize = 250;

/// Upstream `PrefixesSource.Parser`'s `MAX_ENTRIES` (#3382 review finding 5)
/// — a file with more entries than this invalidates the whole file.
const MAVEN_PREFIX_MAX_ENTRIES: usize = 100_000;

/// Whether `line` (one entry of a generated `.meta/prefixes.txt`, e.g.
/// `/com/example`) satisfies every constraint upstream's `PrefixesSource.Parser`
/// enforces on a prefix-file body line: ASCII-only, bounded length, none of
/// the characters the parser treats as forbidden (`:`, `<`, `>`, `\`, or a
/// `//` run), and — since the FILE format is one entry per line — no embedded
/// newline: a groupId reaching here via a percent-decoded path segment (e.g.
/// `PUT .../com%0A%2F/lib/...`) can contain a literal `\n`, which would
/// otherwise pass every other check as a single "valid" line and then split
/// into two lines (one of them the bare, everything-matching `/`) when
/// written out.
fn is_valid_prefix_line(line: &str) -> bool {
    line.starts_with('/')
        && line.len() > 1
        && line.len() <= MAVEN_PREFIX_MAX_LINE_LEN
        && line.is_ascii()
        && !line.contains(':')
        && !line.contains('<')
        && !line.contains('>')
        && !line.contains('\\')
        && !line.contains("//")
        && !line.contains('\n')
        && !line.contains('\r')
}

/// Truncate a `/`-separated prefix path to its first `depth` segments, e.g.
/// `collapse_prefix_depth("/com/example/foo/bar", 2) == "/com/example"`. Used
/// to shrink an oversized prefix set below [`MAVEN_PREFIX_MAX_ENTRIES`] by
/// trading precision for a valid file, the same depth-collapsing shape
/// Central's own prefixes file uses.
fn collapse_prefix_depth(path: &str, depth: usize) -> String {
    let mut out = String::new();
    for segment in path.split('/').filter(|s| !s.is_empty()).take(depth) {
        out.push('/');
        out.push_str(segment);
    }
    out
}

/// Drop prefixes that have a listed ancestor: Resolver accepts a path only if it
/// reaches a leaf, so `/org/acme/sub` would hide every other `org/acme/...` path.
fn drop_nested_prefixes(sorted: Vec<String>) -> Vec<String> {
    let nested: Vec<bool> = sorted
        .iter()
        .map(|p| {
            p.match_indices('/')
                .skip(1)
                .any(|(i, _)| sorted.binary_search_by(|s| s.as_str().cmp(&p[..i])).is_ok())
        })
        .collect();
    sorted
        .into_iter()
        .zip(nested)
        .filter_map(|(p, nested)| (!nested).then_some(p))
        .collect()
}

#[async_trait]
impl FormatHandler for MavenHandler {
    fn format(&self) -> RepositoryFormat {
        RepositoryFormat::Maven
    }

    async fn parse_metadata(&self, path: &str, content: &Bytes) -> Result<serde_json::Value> {
        let coords = Self::parse_coordinates(path)?;

        let mut metadata = serde_json::json!({
            "groupId": coords.group_id,
            "artifactId": coords.artifact_id,
            "version": coords.version,
            "extension": coords.extension,
        });

        if let Some(classifier) = &coords.classifier {
            metadata["classifier"] = serde_json::Value::String(classifier.clone());
        }

        // If it's a POM, parse additional metadata
        if Self::is_pom(path) {
            if let Ok(pom) = Self::parse_pom(content) {
                if let Some(name) = pom.name {
                    metadata["name"] = serde_json::Value::String(name);
                }
                if let Some(description) = pom.description {
                    metadata["description"] = serde_json::Value::String(description);
                }
                if let Some(url) = pom.url {
                    metadata["url"] = serde_json::Value::String(url);
                }
                if let Some(deps) = pom.dependencies {
                    metadata["dependencies"] = serde_json::to_value(deps.dependency)
                        .unwrap_or(serde_json::Value::Array(vec![]));
                }
            }
        }

        Ok(metadata)
    }

    async fn validate(&self, path: &str, content: &Bytes) -> Result<()> {
        // Validate coordinates can be parsed
        let _coords = Self::parse_coordinates(path)?;

        // Validate POM if applicable
        if Self::is_pom(path) {
            let _pom = Self::parse_pom(content)?;
        }

        Ok(())
    }

    async fn generate_index(&self) -> Result<Option<Vec<(String, Bytes)>>> {
        // Maven uses maven-metadata.xml which is generated per artifact
        // This would typically be generated on demand based on DB state
        Ok(None)
    }
}

/// Maven coordinates (GAV)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MavenCoordinates {
    pub group_id: String,
    pub artifact_id: String,
    pub version: String,
    pub classifier: Option<String>,
    pub extension: String,
}

impl MavenCoordinates {
    /// Get the repository path for these coordinates
    pub fn to_path(&self, filename: &str) -> String {
        format!(
            "{}/{}/{}/{}",
            self.group_id.replace('.', "/"),
            self.artifact_id,
            self.version,
            filename
        )
    }

    /// Get the standard filename for these coordinates
    pub fn filename(&self) -> String {
        match &self.classifier {
            Some(c) => format!(
                "{}-{}-{}.{}",
                self.artifact_id, self.version, c, self.extension
            ),
            None => format!("{}-{}.{}", self.artifact_id, self.version, self.extension),
        }
    }
}

/// POM project model (simplified)
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PomProject {
    pub model_version: Option<String>,
    pub group_id: Option<String>,
    pub artifact_id: Option<String>,
    pub version: Option<String>,
    pub packaging: Option<String>,
    pub name: Option<String>,
    pub description: Option<String>,
    pub url: Option<String>,
    pub parent: Option<PomParent>,
    pub dependencies: Option<PomDependencies>,
    /// Maven `<properties>` as a flat `name -> value` map. Deserialized
    /// directly into a map: quick-xml treats the arbitrary-named child
    /// elements of `<properties>` as map entries. (A `#[serde(flatten)]`
    /// wrapper struct fails here with "invalid type: map, expected a
    /// string", which previously made any POM declaring `<properties>`
    /// unparseable.)
    pub properties: Option<std::collections::HashMap<String, String>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PomParent {
    pub group_id: Option<String>,
    pub artifact_id: Option<String>,
    pub version: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct PomDependencies {
    #[serde(default)]
    pub dependency: Vec<PomDependency>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PomDependency {
    pub group_id: String,
    pub artifact_id: String,
    pub version: Option<String>,
    pub scope: Option<String>,
    #[serde(rename = "type")]
    pub dep_type: Option<String>,
    pub classifier: Option<String>,
    pub optional: Option<String>,
}

/// Generate maven-metadata.xml content.
///
/// `last_updated` is written verbatim into the `<lastUpdated>` element. It is
/// supplied by the caller so a Hot path can pin it to `MAX(artifacts.updated_at)`
/// for the GAV rather than recomputing per request — required for the
/// conditional-GET (`ETag` / `304`) caching to actually pay off (#2079).
/// Maven wire format is `YYYYMMDDHHMMSS` in UTC.
pub fn generate_metadata_xml(
    group_id: &str,
    artifact_id: &str,
    versions: &[String],
    latest: &str,
    release: Option<&str>,
    last_updated: &str,
) -> String {
    let mut versions_xml = String::new();
    for v in versions {
        versions_xml.push_str(&format!("      <version>{}</version>\n", v));
    }

    let release_line = match release {
        Some(r) => format!("    <release>{}</release>\n", r),
        None => String::new(),
    };

    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <groupId>{}</groupId>
  <artifactId>{}</artifactId>
  <versioning>
    <latest>{}</latest>
{}    <versions>
{}    </versions>
    <lastUpdated>{}</lastUpdated>
  </versioning>
</metadata>
"#,
        group_id, artifact_id, latest, release_line, versions_xml, last_updated,
    )
}

/// Parse a maven-metadata.xml to extract the version list.
/// Returns (groupId, artifactId, versions).
pub fn parse_metadata_versions(xml: &str) -> Option<(String, String, Vec<String>)> {
    let group_id = xml
        .split("<groupId>")
        .nth(1)?
        .split("</groupId>")
        .next()?
        .to_string();
    let artifact_id = xml
        .split("<artifactId>")
        .nth(1)?
        .split("</artifactId>")
        .next()?
        .to_string();

    let mut versions = Vec::new();
    if let Some(versions_block) = xml.split("<versions>").nth(1) {
        if let Some(versions_block) = versions_block.split("</versions>").next() {
            for segment in versions_block.split("<version>").skip(1) {
                if let Some(ver) = segment.split("</version>").next() {
                    let ver = ver.trim();
                    if !ver.is_empty() {
                        versions.push(ver.to_string());
                    }
                }
            }
        }
    }

    Some((group_id, artifact_id, versions))
}

/// Extract the `<lastUpdated>` timestamp (Maven wire format `YYYYMMDDHHMMSS`)
/// from a maven-metadata.xml, if present. Used when merging virtual-repo member
/// metadata to derive a *stable* aggregate timestamp, so the generated body is
/// byte-reproducible across the separate `maven-metadata.xml` and
/// `maven-metadata.xml.sha1` requests (#1922).
pub fn parse_metadata_last_updated(xml: &str) -> Option<String> {
    let ts = xml
        .split("<lastUpdated>")
        .nth(1)?
        .split("</lastUpdated>")
        .next()?
        .trim();
    if ts.is_empty() {
        None
    } else {
        Some(ts.to_string())
    }
}

/// A `<plugin>` entry from a group-level plugin-prefix maven-metadata.xml
/// (e.g. `org/apache/maven/plugins/maven-metadata.xml`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginPrefixEntry {
    pub name: Option<String>,
    pub prefix: String,
    pub artifact_id: String,
}

/// Minimal XML text escaping for re-emitting merged metadata values.
fn xml_escape_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Minimal XML text unescaping for values read from member metadata.
fn xml_unescape_text(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// Extract the text of a direct child element from an XML fragment.
fn extract_element_text(fragment: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let text = fragment
        .split(open.as_str())
        .nth(1)?
        .split(close.as_str())
        .next()?
        .trim();
    if text.is_empty() {
        None
    } else {
        Some(xml_unescape_text(text))
    }
}

/// Whether a `maven-metadata.xml` document is a group-level plugin-prefix
/// mapping (`<plugins><plugin>...`) rather than an artifact-level version
/// list. Unlike a version list, a peer cannot regenerate this document from
/// the versioned artifacts it receives (#4916).
///
/// Group-level metadata never carries `<versioning>`: that block is the
/// artifact-level (and version-level) version index. A document that has
/// both is an artifact-level index that merely mentions `<plugins>` and must
/// stay on the row-less metadata path (#5693).
pub fn is_plugin_prefix_metadata_document(xml: &str) -> bool {
    xml.contains("<plugins") && !xml.contains("<versioning")
}

/// Whether `path` can name a group-level `maven-metadata.xml`
/// (`groupPath/maven-metadata.xml`), the only place Maven writes a
/// plugin-prefix mapping (#5693).
///
/// A version-level path (`g/a/1.0-SNAPSHOT/maven-metadata.xml`, whose parent
/// segment starts with a digit like every Maven version) never is. A
/// `g/maven-metadata.xml` and a `g/a/maven-metadata.xml` path cannot be told
/// apart by shape alone (`org/apache/maven/plugins` is a groupId), so the
/// artifact-level case is excluded by the body check in
/// [`is_plugin_prefix_metadata_document`].
pub fn is_group_level_metadata_path(path: &str) -> bool {
    let normalized = path.trim_start_matches('/');
    let Some(group_path) = normalized.strip_suffix("/maven-metadata.xml") else {
        return false;
    };
    match group_path.rsplit('/').next() {
        Some(parent) => !parent.is_empty() && !parent.starts_with(|c: char| c.is_ascii_digit()),
        None => false,
    }
}

/// Parse the `<plugins>` block of a group-level plugin-prefix
/// maven-metadata.xml. Returns an empty Vec for documents without plugin
/// entries (such as artifact-level metadata carrying a `<versions>` block).
pub fn parse_plugin_prefix_entries(xml: &str) -> Vec<PluginPrefixEntry> {
    let mut entries = Vec::new();
    let plugins_block = match xml.split("<plugins>").nth(1) {
        Some(block) => block,
        None => return entries,
    };
    let plugins_block = match plugins_block.split("</plugins>").next() {
        Some(block) => block,
        None => return entries,
    };
    for segment in plugins_block.split("<plugin>").skip(1) {
        let plugin = match segment.split("</plugin>").next() {
            Some(plugin) => plugin,
            None => continue,
        };
        if let (Some(prefix), Some(artifact_id)) = (
            extract_element_text(plugin, "prefix"),
            extract_element_text(plugin, "artifactId"),
        ) {
            entries.push(PluginPrefixEntry {
                name: extract_element_text(plugin, "name"),
                prefix,
                artifact_id,
            });
        }
    }
    entries
}

/// Merge a replicated group-level plugin-prefix document into the one a peer
/// already stores (#4916).
///
/// Returns `None` when the incoming document can be stored exactly as sent:
/// every prefix the peer holds is already in it (the usual case, a source
/// that only added entries). Otherwise returns the union, incoming entries
/// first so they win a prefix collision, and the peer's own entries kept.
pub fn merge_replicated_plugin_prefix_metadata(incoming: &str, existing: &str) -> Option<String> {
    let incoming_entries = parse_plugin_prefix_entries(incoming);
    let peer_only = parse_plugin_prefix_entries(existing)
        .iter()
        .any(|held| !incoming_entries.iter().any(|e| e.prefix == held.prefix));
    if !peer_only {
        return None;
    }
    merge_plugin_prefix_metadata(&[incoming.to_string(), existing.to_string()])
}

/// Merge group-level plugin-prefix metadata documents from the members of a
/// virtual repository. `<plugin>` entries are deduped by `<prefix>` with
/// first-writer-wins order. Returns `None` when no document contributes any
/// plugin entry (e.g. all documents are artifact-level version metadata),
/// so callers can fall through to their not-found handling.
pub fn merge_plugin_prefix_metadata(docs: &[String]) -> Option<String> {
    let mut merged: Vec<PluginPrefixEntry> = Vec::new();
    for doc in docs {
        for entry in parse_plugin_prefix_entries(doc) {
            if !merged.iter().any(|e| e.prefix == entry.prefix) {
                merged.push(entry);
            }
        }
    }
    if merged.is_empty() {
        return None;
    }

    let mut plugins_xml = String::new();
    for entry in &merged {
        plugins_xml.push_str("    <plugin>\n");
        if let Some(ref name) = entry.name {
            plugins_xml.push_str(&format!("      <name>{}</name>\n", xml_escape_text(name)));
        }
        plugins_xml.push_str(&format!(
            "      <prefix>{}</prefix>\n",
            xml_escape_text(&entry.prefix)
        ));
        plugins_xml.push_str(&format!(
            "      <artifactId>{}</artifactId>\n",
            xml_escape_text(&entry.artifact_id)
        ));
        plugins_xml.push_str("    </plugin>\n");
    }

    Some(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <plugins>
{}  </plugins>
</metadata>
"#,
        plugins_xml
    ))
}

/// Check if a path is a checksum request. Returns the base path and checksum type.
pub(crate) fn parse_checksum_path(path: &str) -> Option<(&str, ChecksumType)> {
    if let Some(base) = path.strip_suffix(".sha512") {
        Some((base, ChecksumType::Sha512))
    } else if let Some(base) = path.strip_suffix(".sha256") {
        Some((base, ChecksumType::Sha256))
    } else if let Some(base) = path.strip_suffix(".sha1") {
        Some((base, ChecksumType::Sha1))
    } else if let Some(base) = path.strip_suffix(".md5") {
        Some((base, ChecksumType::Md5))
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum ChecksumType {
    Md5,
    Sha1,
    Sha256,
    Sha512,
}

/// Whether a hosted Maven `path` is stored WITHOUT an artifact row: checksum
/// sidecars and `maven-metadata.xml` are row-less puts (see `upload`). The
/// storage reindex (#1570) must never register these as artifacts.
pub(crate) fn is_rowless_maven_path(path: &str) -> bool {
    parse_checksum_path(path).is_some() || MavenHandler::is_metadata(path)
}

pub(crate) fn content_type_for_path(path: &str) -> &'static str {
    if path.ends_with(".pom") || path.ends_with(".xml") {
        "text/xml"
    } else if path.ends_with(".jar") || path.ends_with(".war") || path.ends_with(".ear") {
        "application/java-archive"
    } else if path.ends_with(".asc") {
        "text/plain"
    } else {
        "application/octet-stream"
    }
}

/// The version directory of a Maven file path, with its trailing `/`
/// (`com/acme/demo/1.0/demo-1.0.jar` -> `com/acme/demo/1.0/`): the directory
/// whose files together make up the version (#4633).
pub(crate) fn maven_version_directory(path: &str) -> Option<&str> {
    path.rfind('/').map(|i| &path[..=i])
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_coordinates() {
        let coords = MavenHandler::parse_coordinates(
            "org/apache/maven/maven-core/3.8.1/maven-core-3.8.1.jar",
        )
        .unwrap();
        assert_eq!(coords.group_id, "org.apache.maven");
        assert_eq!(coords.artifact_id, "maven-core");
        assert_eq!(coords.version, "3.8.1");
        assert_eq!(coords.classifier, None);
        assert_eq!(coords.extension, "jar");
    }

    #[test]
    fn test_grouped_package_name_normalizes_gav_path() {
        // #2723: a Maven GAV path normalizes to `groupId:artifactId`,
        // matching what the dedicated upload handler records.
        assert_eq!(
            MavenHandler::grouped_package_name(
                "org/apache/maven/maven-core/3.8.1/maven-core-3.8.1.jar",
                "maven-core-3.8.1.jar",
            ),
            "org.apache.maven:maven-core"
        );
    }

    #[test]
    fn test_grouped_package_name_falls_back_on_non_gav_path() {
        // A path that is not a parseable Maven GAV layout keeps the bare name,
        // so non-Maven-shaped keys are never mangled.
        assert_eq!(
            MavenHandler::grouped_package_name("not-a-gav.bin", "not-a-gav.bin"),
            "not-a-gav.bin"
        );
    }

    #[test]
    fn test_parse_coordinates_with_classifier() {
        let coords = MavenHandler::parse_coordinates(
            "org/apache/maven/maven-core/3.8.1/maven-core-3.8.1-sources.jar",
        )
        .unwrap();
        assert_eq!(coords.group_id, "org.apache.maven");
        assert_eq!(coords.artifact_id, "maven-core");
        assert_eq!(coords.version, "3.8.1");
        assert_eq!(coords.classifier, Some("sources".to_string()));
        assert_eq!(coords.extension, "jar");
    }

    #[test]
    fn test_parse_pom_coordinates() {
        let coords =
            MavenHandler::parse_coordinates("com/example/mylib/1.0.0/mylib-1.0.0.pom").unwrap();
        assert_eq!(coords.group_id, "com.example");
        assert_eq!(coords.artifact_id, "mylib");
        assert_eq!(coords.version, "1.0.0");
        assert_eq!(coords.extension, "pom");
    }

    /// #4102 audit: the nuspec reader failed on the XML declaration; a POM
    /// with a declaration, a byte-order mark and CRLF line endings parses.
    #[test]
    fn test_parse_pom_with_declaration_bom_and_crlf() {
        let body = "<project><groupId>com.acme</groupId><artifactId>widget</artifactId>\r\n\
                    <version>1.0</version></project>";
        let declared = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\r\n{body}");
        for (what, xml) in [
            ("declaration + CRLF", declared.clone()),
            ("BOM + declaration + CRLF", format!("\u{feff}{declared}")),
        ] {
            let pom =
                MavenHandler::parse_pom(xml.as_bytes()).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(pom.artifact_id.as_deref(), Some("widget"), "{what}");
        }
    }

    #[test]
    fn test_parse_pom_with_properties_and_dependencies() {
        // Regression: a POM declaring <properties> previously failed to parse
        // entirely ("invalid type: map, expected a string"), which made
        // validate() reject such uploads and left the SBOM without declared
        // dependencies (#870). Real-world POMs almost always declare
        // properties, so this must parse.
        let pom = b"<project>\
            <groupId>com.example</groupId><artifactId>app</artifactId><version>1.0.0</version>\
            <properties>\
                <java.version>17</java.version>\
                <guava.version>32.1.3-jre</guava.version>\
            </properties>\
            <dependencies>\
                <dependency><groupId>com.google.guava</groupId><artifactId>guava</artifactId><version>${guava.version}</version></dependency>\
            </dependencies>\
        </project>";
        let parsed = MavenHandler::parse_pom(pom).expect("POM with <properties> must parse");
        let props = parsed.properties.expect("properties present");
        assert_eq!(props.get("java.version").map(|s| s.as_str()), Some("17"));
        assert_eq!(
            props.get("guava.version").map(|s| s.as_str()),
            Some("32.1.3-jre")
        );
        let deps = parsed.dependencies.expect("dependencies present");
        assert_eq!(deps.dependency.len(), 1);
        assert_eq!(deps.dependency[0].artifact_id, "guava");
    }

    #[test]
    fn test_coordinates_to_path() {
        let coords = MavenCoordinates {
            group_id: "com.example".to_string(),
            artifact_id: "mylib".to_string(),
            version: "1.0.0".to_string(),
            classifier: None,
            extension: "jar".to_string(),
        };
        assert_eq!(
            coords.to_path("mylib-1.0.0.jar"),
            "com/example/mylib/1.0.0/mylib-1.0.0.jar"
        );
    }

    #[test]
    fn test_parse_snapshot_coordinates() {
        // SNAPSHOT version with exact -SNAPSHOT filename
        let coords = MavenHandler::parse_coordinates(
            "com/example/test/1.0.0-SNAPSHOT/test-1.0.0-SNAPSHOT.jar",
        )
        .unwrap();
        assert_eq!(coords.group_id, "com.example");
        assert_eq!(coords.artifact_id, "test");
        assert_eq!(coords.version, "1.0.0-SNAPSHOT");
        assert_eq!(coords.classifier, None);
        assert_eq!(coords.extension, "jar");
    }

    #[test]
    fn test_parse_snapshot_timestamp_coordinates() {
        // SNAPSHOT version with timestamp-resolved filename (Maven deploy format)
        // The timestamp-build suffix should NOT be treated as a classifier.
        let coords = MavenHandler::parse_coordinates(
            "com/example/test/1.0.0-SNAPSHOT/test-1.0.0-20260211.124623-1.jar",
        )
        .unwrap();
        assert_eq!(coords.group_id, "com.example");
        assert_eq!(coords.artifact_id, "test");
        assert_eq!(coords.version, "1.0.0-SNAPSHOT");
        assert_eq!(coords.classifier, None);
        assert_eq!(coords.extension, "jar");
    }

    #[test]
    fn test_parse_snapshot_timestamp_with_classifier() {
        // A timestamped SNAPSHOT with an actual classifier (sources/javadoc)
        let coords = MavenHandler::parse_coordinates(
            "com/example/test/1.2.3-SNAPSHOT/test-1.2.3-20260211.124623-1-sources.jar",
        )
        .unwrap();
        assert_eq!(coords.artifact_id, "test");
        assert_eq!(coords.version, "1.2.3-SNAPSHOT");
        assert_eq!(coords.classifier, Some("sources".to_string()));
        assert_eq!(coords.extension, "jar");
    }

    #[test]
    fn release_file_prefixes_scope_one_release() {
        let scope = MavenHandler::release_file_prefixes;
        for file in ["lib-1.0.jar", "lib-1.0.pom", "lib-1.0-sources.jar.sha1"] {
            assert_eq!(
                scope(&format!("com/example/lib/1.0/{file}")),
                ["com/example/lib/1.0/"],
                "{file}"
            );
        }
        // The short sbt plugin filename.
        assert_eq!(
            scope("com/example/sbt-foo_2.12_1.0/2.0.4/sbt-foo-2.0.4.jar"),
            ["com/example/sbt-foo_2.12_1.0/2.0.4/"]
        );
        // The version also occurs inside the artifact id.
        assert_eq!(
            scope("com/example/foo-10/1/foo-10-1.jar"),
            ["com/example/foo-10/1/"]
        );
        let ext = "com/example/lib-1.0-ext/1.0-SNAPSHOT";
        for build in [
            "lib-1.0-ext-1.0-20260211.124623-1",
            "lib-1.0-ext-1.0-SNAPSHOT",
        ] {
            assert_eq!(
                scope(&format!("{ext}/{build}-sources.jar")),
                [format!("{ext}/{build}."), format!("{ext}/{build}-")]
            );
        }
        // One build of a SNAPSHOT, not the whole directory.
        let dir = "com/example/lib/1.0-SNAPSHOT";
        assert_eq!(
            scope(&format!("{dir}/lib-1.0-20260211.124623-1-sources.jar")),
            [
                format!("{dir}/lib-1.0-20260211.124623-1."),
                format!("{dir}/lib-1.0-20260211.124623-1-"),
            ]
        );
        assert_eq!(
            scope(&format!("{dir}/lib-1.0-SNAPSHOT.jar")),
            [
                format!("{dir}/lib-1.0-SNAPSHOT."),
                format!("{dir}/lib-1.0-SNAPSHOT-"),
            ]
        );
        // Not a file of one version.
        for path in [
            "com/example/lib/maven-metadata.xml",
            "com/example/lib/1.0-SNAPSHOT/maven-metadata.xml",
            "com/example/lib/1.0/other-2.0.jar",
            "com/example/lib/1.0/lib-1.01.jar",
            "lib-1.0.jar",
            "",
        ] {
            assert!(scope(path).is_empty(), "{path}");
        }
    }

    #[test]
    fn test_strip_snapshot_timestamp() {
        assert_eq!(
            MavenHandler::strip_snapshot_timestamp("-20260314.155654-1.jar"),
            ".jar"
        );
        assert_eq!(
            MavenHandler::strip_snapshot_timestamp("-20260314.155654-1-sources.jar"),
            "-sources.jar"
        );
        assert_eq!(
            MavenHandler::strip_snapshot_timestamp("-20260314.155654-12.pom"),
            ".pom"
        );
        // Non-timestamp remainders returned unchanged
        assert_eq!(
            MavenHandler::strip_snapshot_timestamp("-sources.jar"),
            "-sources.jar"
        );
        assert_eq!(MavenHandler::strip_snapshot_timestamp(".jar"), ".jar");
    }

    #[test]
    fn test_parse_snapshot_pom() {
        let coords = MavenHandler::parse_coordinates(
            "com/example/test/1.0.0-SNAPSHOT/test-1.0.0-20260211.124623-1.pom",
        )
        .unwrap();
        assert_eq!(coords.artifact_id, "test");
        assert_eq!(coords.version, "1.0.0-SNAPSHOT");
        assert_eq!(coords.extension, "pom");
    }

    #[test]
    fn test_parse_coordinates_rejects_empty_classifier() {
        // `artifact-version-.ext` has a dangling hyphen and an empty
        // classifier. It is not a valid Maven coordinate; the parser
        // must reject it rather than returning `Some("")`. The Maven
        // virtual-repo fallback (#1399) relies on this to refuse routing
        // empty-classifier paths around their SQL row.
        let result = MavenHandler::parse_coordinates("g/a/1.0/a-1.0-.jar");
        assert!(
            result.is_err(),
            "empty-classifier coordinate must not parse as a valid Maven path"
        );
    }

    #[test]
    fn test_parse_snapshot_metadata() {
        // maven-metadata.xml in a SNAPSHOT version directory should still work
        let coords =
            MavenHandler::parse_coordinates("com/example/test/1.0.0-SNAPSHOT/maven-metadata.xml")
                .unwrap();
        assert_eq!(coords.artifact_id, "test");
        assert_eq!(coords.version, "1.0.0-SNAPSHOT");
        assert_eq!(coords.extension, "maven-metadata.xml");
    }

    #[test]
    fn test_is_prefixes_file() {
        assert!(MavenHandler::is_prefixes_file(".meta/prefixes.txt"));
        assert!(MavenHandler::is_prefixes_file("/.meta/prefixes.txt"));
        assert!(!MavenHandler::is_prefixes_file("prefixes.txt"));
        assert!(!MavenHandler::is_prefixes_file(
            "com/example/mylib/1.0.0/mylib-1.0.0.jar"
        ));
        assert!(!MavenHandler::is_prefixes_file("maven-metadata.xml"));
    }

    #[test]
    fn test_generate_prefixes_txt_sorts_and_dedupes() {
        let txt = MavenHandler::generate_prefixes_txt(vec![
            "/org/apache/maven".to_string(),
            "/com/example".to_string(),
            "/org/apache/maven".to_string(),
        ]);
        let mut lines = txt.lines();
        assert_eq!(lines.next(), Some("## repository-prefixes/2.0"));
        assert_eq!(lines.next(), Some("/com/example"));
        assert_eq!(lines.next(), Some("/org/apache/maven"));
        assert_eq!(lines.next(), None);
    }

    #[test]
    fn test_generate_prefixes_txt_empty_is_header_only() {
        let txt = MavenHandler::generate_prefixes_txt(vec![]);
        assert_eq!(txt, "## repository-prefixes/2.0\n");
    }

    #[test]
    fn test_prefixes_txt_header_is_repository_prefixes_2_0() {
        let txt = MavenHandler::generate_prefixes_txt(vec!["/com/example".to_string()]);
        assert_eq!(
            txt.lines().next(),
            Some("## repository-prefixes/2.0"),
            "Resolver's PrefixesSource.Parser accepts exactly this magic on \
             line 1 and discards the whole file otherwise"
        );
    }

    #[test]
    fn test_generate_prefixes_txt_drops_invalid_lines() {
        let txt = MavenHandler::generate_prefixes_txt(vec![
            "/com/example".to_string(),
            "/com/example\u{00e9}".to_string(), // non-ASCII
            "/com:example".to_string(),         // forbidden `:`
            format!("/{}", "a".repeat(260)),    // over MAX_LINE_LENGTH
            "/com\n/".to_string(),              // injected bare "/" via newline
            "/".to_string(),                    // bare "/" outright
        ]);
        let lines: Vec<&str> = txt.lines().collect();
        assert_eq!(
            lines,
            ["## repository-prefixes/2.0", "/com/example"],
            "every malformed line must be dropped, not just asserted on: {}",
            txt
        );
    }

    #[test]
    fn test_generate_prefixes_txt_collapses_depth_over_max_entries() {
        let paths: Vec<String> = (0..MAVEN_PREFIX_MAX_ENTRIES + 1)
            .map(|i| format!("/com/example/g{}/a{}", i, i))
            .collect();
        let txt = MavenHandler::generate_prefixes_txt(paths);
        let lines: Vec<&str> = txt.lines().skip(1).collect();
        assert!(
            lines.len() <= MAVEN_PREFIX_MAX_ENTRIES,
            "expected the depth-collapsed set to fit under the cap, got {}",
            lines.len()
        );
        for line in &lines {
            assert_eq!(
                line.matches('/').count(),
                2,
                "expected every collapsed line to have exactly 2 segments: {}",
                line
            );
        }
    }

    /// Resolver 2.x `PrefixTree.acceptedPath`: walk the path down the tree and
    /// accept only on reaching a leaf.
    fn resolver_accepts(prefix_file: &str, path: &str) -> bool {
        let prefixes: Vec<&str> = prefix_file.lines().filter(|l| l.starts_with('/')).collect();
        let mut node = String::new();
        for segment in path.split('/').filter(|s| !s.is_empty()) {
            node.push('/');
            node.push_str(segment);
            let child = format!("{node}/");
            if !prefixes.iter().any(|p| *p == node || p.starts_with(&child)) {
                return false;
            }
            if !prefixes.iter().any(|p| p.starts_with(&child)) {
                return true;
            }
        }
        false
    }

    #[test]
    fn test_generate_prefixes_txt_drops_nested_prefixes() {
        let txt = MavenHandler::generate_prefixes_txt(vec![
            "/org/acme/sub/deep".to_string(),
            "/org/acme".to_string(),
            "/org/acme-x".to_string(),
            "/org/acme/sub".to_string(),
            "/org/acmex/y".to_string(),
            "/com/x".to_string(),
        ]);
        let lines: Vec<&str> = txt.lines().skip(1).collect();
        assert_eq!(
            lines,
            ["/com/x", "/org/acme", "/org/acme-x", "/org/acmex/y"]
        );
    }

    #[test]
    fn test_generate_prefixes_txt_lets_resolver_reach_every_stored_group() {
        let groups = ["/org/acme", "/org/acme/sub", "/org/acme-x", "/com/x"];
        let txt = MavenHandler::generate_prefixes_txt(groups.map(String::from).to_vec());
        for group in groups {
            let path = format!("{group}/lib/1.0/lib-1.0.jar");
            assert!(resolver_accepts(&txt, &path), "{path} rejected by:\n{txt}");
        }
        assert!(!resolver_accepts(&txt, "/org/other/lib/1.0/lib-1.0.jar"));
    }

    #[test]
    fn test_generate_prefixes_txt_collapse_does_not_leave_nested_prefixes() {
        let mut paths: Vec<String> = (0..MAVEN_PREFIX_MAX_ENTRIES + 1)
            .map(|i| format!("/com/example/g{}/a{}", i, i))
            .collect();
        paths.push("/com".to_string());
        let txt = MavenHandler::generate_prefixes_txt(paths);
        assert_eq!(txt, "## repository-prefixes/2.0\n/com\n");
    }

    #[test]
    fn test_generate_metadata() {
        let xml = generate_metadata_xml(
            "com.example",
            "mylib",
            &["1.0.0".to_string(), "1.1.0".to_string()],
            "1.1.0",
            Some("1.1.0"),
            "20240101000000",
        );
        assert!(xml.contains("<groupId>com.example</groupId>"));
        assert!(xml.contains("<artifactId>mylib</artifactId>"));
        assert!(xml.contains("<latest>1.1.0</latest>"));
        assert!(xml.contains("<release>1.1.0</release>"));
        assert!(xml.contains("<lastUpdated>20240101000000</lastUpdated>"));
    }

    #[test]
    fn test_generate_metadata_default_last_updated_format() {
        let xml = generate_metadata_xml(
            "com.example",
            "mylib",
            &["1.0.0".to_string()],
            "1.0.0",
            None,
            "20250208235959",
        );
        // no release block when None
        assert!(!xml.contains("<release>"));
        assert!(xml.contains("<lastUpdated>20250208235959</lastUpdated>"));
    }

    #[test]
    fn test_parse_metadata_versions() {
        let xml = generate_metadata_xml(
            "com.example",
            "my-lib",
            &["1.0.0".into(), "1.1.0".into()],
            "1.1.0",
            Some("1.1.0"),
            "20240101000000",
        );
        let (g, a, versions) = parse_metadata_versions(&xml).unwrap();
        assert_eq!(g, "com.example");
        assert_eq!(a, "my-lib");
        assert_eq!(versions, vec!["1.0.0", "1.1.0"]);
    }

    #[test]
    fn test_parse_metadata_last_updated() {
        let xml = generate_metadata_xml(
            "com.example",
            "my-lib",
            &["1.0.0".into()],
            "1.0.0",
            Some("1.0.0"),
            "20260704133248",
        );
        assert_eq!(
            parse_metadata_last_updated(&xml).as_deref(),
            Some("20260704133248")
        );
        // No `<lastUpdated>` element -> None, so callers fall back to wall clock.
        assert_eq!(parse_metadata_last_updated("<metadata></metadata>"), None);
        // Present but empty -> None.
        assert_eq!(
            parse_metadata_last_updated("<lastUpdated>  </lastUpdated>"),
            None
        );
    }

    const PLUGIN_PREFIX_DOC_A: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <plugins>
    <plugin>
      <name>Apache Maven Compiler Plugin</name>
      <prefix>compiler</prefix>
      <artifactId>maven-compiler-plugin</artifactId>
    </plugin>
    <plugin>
      <name>Apache Maven Deploy Plugin</name>
      <prefix>deploy</prefix>
      <artifactId>maven-deploy-plugin</artifactId>
    </plugin>
  </plugins>
</metadata>
"#;

    const PLUGIN_PREFIX_DOC_B: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<metadata>
  <plugins>
    <plugin>
      <name>Other Compiler Plugin</name>
      <prefix>compiler</prefix>
      <artifactId>other-compiler-plugin</artifactId>
    </plugin>
    <plugin>
      <name>Versions Maven Plugin</name>
      <prefix>versions</prefix>
      <artifactId>versions-maven-plugin</artifactId>
    </plugin>
  </plugins>
</metadata>
"#;

    #[test]
    fn plugin_prefix_detection_requires_group_level_shape_5693() {
        assert!(is_plugin_prefix_metadata_document(PLUGIN_PREFIX_DOC_A));
        let artifact_level = "<metadata><groupId>com.x</groupId><artifactId>lib</artifactId>\
            <versioning><versions><version>1.0</version></versions></versioning>\
            <plugins><plugin><prefix>p</prefix></plugin></plugins></metadata>";
        assert!(!is_plugin_prefix_metadata_document(artifact_level));
        assert!(!is_plugin_prefix_metadata_document(
            "<metadata><versioning/></metadata>"
        ));

        assert!(is_group_level_metadata_path(
            "org/apache/maven/plugins/maven-metadata.xml"
        ));
        assert!(is_group_level_metadata_path("/com/maven-metadata.xml"));
        assert!(is_group_level_metadata_path("com/x/lib/maven-metadata.xml"));
        assert!(!is_group_level_metadata_path(
            "com/x/lib/1.0-SNAPSHOT/maven-metadata.xml"
        ));
        assert!(!is_group_level_metadata_path(
            "com/x/lib/2.0/maven-metadata.xml"
        ));
        assert!(!is_group_level_metadata_path("maven-metadata.xml"));
        assert!(!is_group_level_metadata_path("com/x/lib/lib-1.0.pom"));
    }

    #[test]
    fn test_parse_plugin_prefix_entries() {
        let entries = parse_plugin_prefix_entries(PLUGIN_PREFIX_DOC_A);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].prefix, "compiler");
        assert_eq!(entries[0].artifact_id, "maven-compiler-plugin");
        assert_eq!(
            entries[0].name.as_deref(),
            Some("Apache Maven Compiler Plugin")
        );
        assert_eq!(entries[1].prefix, "deploy");
        assert_eq!(entries[1].artifact_id, "maven-deploy-plugin");
        assert_eq!(
            entries[1].name.as_deref(),
            Some("Apache Maven Deploy Plugin")
        );
    }

    #[test]
    fn test_parse_plugin_prefix_entries_versions_doc_is_empty() {
        let xml = generate_metadata_xml(
            "com.example",
            "my-lib",
            &["1.0.0".into(), "1.1.0".into()],
            "1.1.0",
            Some("1.1.0"),
            "20240101000000",
        );
        assert!(parse_plugin_prefix_entries(&xml).is_empty());
    }

    #[test]
    fn test_merge_plugin_prefix_metadata_union_dedup_by_prefix() {
        let merged = merge_plugin_prefix_metadata(&[
            PLUGIN_PREFIX_DOC_A.to_string(),
            PLUGIN_PREFIX_DOC_B.to_string(),
        ])
        .unwrap();
        // Single <plugins> block.
        assert_eq!(merged.matches("<plugins>").count(), 1);
        assert_eq!(merged.matches("</plugins>").count(), 1);
        // Union of distinct prefixes from both members.
        assert!(merged.contains("<prefix>compiler</prefix>"));
        assert!(merged.contains("<prefix>deploy</prefix>"));
        assert!(merged.contains("<prefix>versions</prefix>"));
        assert!(merged.contains("<artifactId>maven-deploy-plugin</artifactId>"));
        assert!(merged.contains("<artifactId>versions-maven-plugin</artifactId>"));
        // Deduped by prefix, first-writer-wins: doc A's compiler entry kept,
        // doc B's overlapping compiler entry dropped.
        assert_eq!(merged.matches("<prefix>compiler</prefix>").count(), 1);
        assert!(merged.contains("<artifactId>maven-compiler-plugin</artifactId>"));
        assert!(!merged.contains("other-compiler-plugin"));
        // First-writer-wins order: compiler (doc A) before versions (doc B).
        assert!(
            merged.find("<prefix>compiler</prefix>").unwrap()
                < merged.find("<prefix>versions</prefix>").unwrap()
        );
    }

    #[test]
    fn test_merge_replicated_plugin_prefix_metadata_4916() {
        let peer = r#"<metadata><plugins>
<plugin><prefix>local</prefix><artifactId>local-maven-plugin</artifactId></plugin>
<plugin><prefix>shared</prefix><artifactId>old-maven-plugin</artifactId></plugin>
</plugins></metadata>"#;
        let covering = r#"<metadata><plugins>
<plugin><prefix>shared</prefix><artifactId>new-maven-plugin</artifactId></plugin>
<plugin><prefix>local</prefix><artifactId>local-maven-plugin</artifactId></plugin>
</plugins></metadata>"#;
        assert!(
            merge_replicated_plugin_prefix_metadata(covering, peer).is_none(),
            "a document that covers every stored prefix is stored as sent"
        );

        let partial = r#"<metadata><plugins>
<plugin><prefix>shared</prefix><artifactId>new-maven-plugin</artifactId></plugin>
</plugins></metadata>"#;
        let merged = merge_replicated_plugin_prefix_metadata(partial, peer).unwrap();
        let entries = parse_plugin_prefix_entries(&merged);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].prefix, "shared");
        assert_eq!(entries[0].artifact_id, "new-maven-plugin");
        assert_eq!(entries[1].prefix, "local");
    }

    #[test]
    fn test_merge_plugin_prefix_metadata_none_for_no_plugins() {
        assert!(merge_plugin_prefix_metadata(&[]).is_none());
        let versions_doc = generate_metadata_xml(
            "com.example",
            "my-lib",
            &["1.0.0".into()],
            "1.0.0",
            Some("1.0.0"),
            "20240101000000",
        );
        assert!(merge_plugin_prefix_metadata(&[versions_doc, "<metadata/>".to_string()]).is_none());
    }

    #[test]
    fn test_parse_sbt_plugin_short_filename() {
        // sbt plugins publish under `artifact_2.12_1.0/` but write filenames in
        // the short form without the cross-version suffix (`artifact-2.0.4.jar`).
        let coords =
            MavenHandler::parse_coordinates("com/example/sbt-foo_2.12_1.0/2.0.4/sbt-foo-2.0.4.jar")
                .unwrap();
        assert_eq!(coords.artifact_id, "sbt-foo_2.12_1.0");
        assert_eq!(coords.version, "2.0.4");
        assert_eq!(coords.classifier, None);
        assert_eq!(coords.extension, "jar");
    }

    #[test]
    fn test_parse_sbt_plugin_single_underscore() {
        // Plugins with a single cross-version component (scala version only)
        // must also be handled by the short-filename path.
        let coords =
            MavenHandler::parse_coordinates("com/example/sbt-foo_2.12/2.0.4/sbt-foo-2.0.4.jar")
                .unwrap();
        assert_eq!(coords.artifact_id, "sbt-foo_2.12");
        assert_eq!(coords.version, "2.0.4");
        assert_eq!(coords.classifier, None);
        assert_eq!(coords.extension, "jar");
    }

    #[test]
    fn test_parse_sbt_plugin_snapshot_timestamp() {
        // sbt SNAPSHOT plugins may publish timestamp-resolved filenames.
        let coords = MavenHandler::parse_coordinates(
            "com/example/sbt-foo_2.12_1.0/2.0.4-SNAPSHOT/sbt-foo-2.0.4-20240101.120000-3.jar",
        )
        .unwrap();
        assert_eq!(coords.artifact_id, "sbt-foo_2.12_1.0");
        assert_eq!(coords.version, "2.0.4-SNAPSHOT");
        assert_eq!(coords.classifier, None);
        assert_eq!(coords.extension, "jar");
    }

    #[test]
    fn test_parse_sbt_plugin_exact_snapshot_not_misclassified() {
        // Exact-SNAPSHOT filename (`sbt-foo-2.0.4-SNAPSHOT.jar`) must NOT parse
        // `-SNAPSHOT` as a classifier — it should be a no-classifier `.jar`.
        let coords = MavenHandler::parse_coordinates(
            "com/example/sbt-foo_2.12_1.0/2.0.4-SNAPSHOT/sbt-foo-2.0.4-SNAPSHOT.jar",
        )
        .unwrap();
        assert_eq!(coords.classifier, None);
        assert_eq!(coords.extension, "jar");
    }

    #[test]
    fn test_merge_plugin_prefix_metadata_escapes_ampersand() {
        let doc = r#"<metadata>
  <plugins>
    <plugin>
      <name>Build &amp; Release Plugin</name>
      <prefix>build</prefix>
      <artifactId>build-release-plugin</artifactId>
    </plugin>
  </plugins>
</metadata>
"#
        .to_string();
        let entries = parse_plugin_prefix_entries(&doc);
        assert_eq!(entries[0].name.as_deref(), Some("Build & Release Plugin"));
        let merged = merge_plugin_prefix_metadata(&[doc]).unwrap();
        assert!(merged.contains("<name>Build &amp; Release Plugin</name>"));
        assert!(!merged.contains("& Release"));
    }
}
