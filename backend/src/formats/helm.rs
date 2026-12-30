//! Helm chart format handler.
//!
//! Implements Helm chart repository for Kubernetes Helm charts.
//! Supports .tgz chart packages and index.yaml generation.

use async_trait::async_trait;
use bytes::Bytes;
use flate2::read::MultiGzDecoder;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use tar::Archive;

use crate::error::{AppError, Result};
use crate::formats::FormatHandler;
use crate::models::repository::RepositoryFormat;

/// Maximum number of decompressed bytes read from a single tar entry
/// (e.g. Chart.yaml / values.yaml) before rejecting the upload.
///
/// A well-formed Chart.yaml / values.yaml is well under a few hundred KiB.
/// Capping the per-entry read defends against gzip/tar decompression bombs:
/// a small compressed payload can otherwise inflate to gigabytes and exhaust
/// backend memory. The compressed-body limit (axum `DefaultBodyLimit`) only
/// bounds the COMPRESSED request, not the decompressed output, so an explicit
/// cap on the inflated stream is required here.
const MAX_METADATA_ENTRY_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB

/// Read a tar entry into a `String`, capping the decompressed size at
/// `MAX_METADATA_ENTRY_BYTES`. Rejects gzip/tar decompression bombs by
/// failing fast once the cap is exceeded, before unbounded buffering.
fn read_capped_entry_to_string<R: Read>(entry: R, what: &str) -> Result<String> {
    // Read one extra byte so we can detect "limit exceeded" rather than a
    // payload that exactly fills the cap.
    let mut limited = entry.take(MAX_METADATA_ENTRY_BYTES + 1);
    let mut content = String::new();
    limited
        .read_to_string(&mut content)
        .map_err(|e| AppError::Validation(format!("Failed to read {}: {}", what, e)))?;

    if content.len() as u64 > MAX_METADATA_ENTRY_BYTES {
        return Err(AppError::Validation(format!(
            "{} exceeds maximum allowed size of {} bytes",
            what, MAX_METADATA_ENTRY_BYTES
        )));
    }

    Ok(content)
}

/// Helm format handler
pub struct HelmHandler;

impl HelmHandler {
    pub fn new() -> Self {
        Self
    }

    /// Parse Helm chart path
    /// Formats:
    ///   index.yaml                    - Repository index
    ///   <chart>-<version>.tgz         - Chart package
    ///   charts/<chart>-<version>.tgz  - Chart package in charts dir
    pub fn parse_path(path: &str) -> Result<HelmPathInfo> {
        let path = path.trim_start_matches('/');

        // Repository index
        if path == "index.yaml" || path.ends_with("/index.yaml") {
            return Ok(HelmPathInfo {
                name: None,
                version: None,
                is_index: true,
                filename: Some("index.yaml".to_string()),
            });
        }

        // Chart package
        if path.ends_with(".tgz") {
            let filename = path.rsplit('/').next().unwrap_or(path);
            let (name, version) = Self::parse_chart_filename(filename)?;
            return Ok(HelmPathInfo {
                name: Some(name),
                version: Some(version),
                is_index: false,
                filename: Some(filename.to_string()),
            });
        }

        Err(AppError::Validation(format!(
            "Invalid Helm chart path: {}",
            path
        )))
    }

    /// Returns true if `segment` looks like a chart version token.
    ///
    /// Accepts plain semver (`1.24.0`) as well as OCI-style `v`-prefixed tags
    /// (`v1.14.0`). To avoid mistaking a chart-name segment such as `2nd` for a
    /// version, the leading numeric run (after an optional `v`/`V`) must be
    /// followed by a version-structural character (`.`, `-`, `+`) or the end of
    /// the token — not an alphabetic continuation like `nd`.
    fn looks_like_version_start(segment: &str) -> bool {
        let bytes = segment.as_bytes();
        let mut i = 0;
        // Optional leading v / V (OCI-style tag).
        if matches!(bytes.first(), Some(b'v') | Some(b'V')) {
            i = 1;
        }
        // Require at least one digit.
        let digits_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == digits_start {
            return false;
        }
        // The numeric run must end the token or be followed by version syntax.
        matches!(bytes.get(i), None | Some(b'.') | Some(b'-') | Some(b'+'))
    }

    /// Parse chart filename to extract name and version.
    ///
    /// Format: `<name>-<version>.tgz`
    ///
    /// The version may contain hyphens itself (semver pre-release / build
    /// metadata such as `1.24.0-rc.1` or `1.0.0-alpha.1+build.5`), so we cannot
    /// simply split on the last hyphen. Instead we scan hyphen boundaries from
    /// left to right and pick the FIRST one whose right-hand side looks like the
    /// start of a version (leading digit, or `v`/`V` + digit). This keeps the
    /// chart name greedy while still capturing the full version, including
    /// pre-release suffixes that the naive last-hyphen split would truncate.
    fn parse_chart_filename(filename: &str) -> Result<(String, String)> {
        let stem = filename.trim_end_matches(".tgz");

        // Candidate split points: every hyphen that is not the first character.
        // Walk left-to-right so the chart name stays as long as possible and the
        // version captures any embedded pre-release hyphens.
        for (idx, _) in stem.match_indices('-') {
            if idx == 0 {
                continue;
            }
            let chart_name = &stem[..idx];
            let version = &stem[idx + 1..];
            if !version.is_empty() && Self::looks_like_version_start(version) {
                return Ok((chart_name.to_string(), version.to_string()));
            }
        }

        Err(AppError::Validation(format!(
            "Invalid Helm chart filename: {}",
            filename
        )))
    }

    /// Extract Chart.yaml from chart package.
    pub fn extract_chart_yaml(content: &[u8]) -> Result<ChartYaml> {
        Self::extract_chart_yaml_from_reader(content)
    }

    /// Extract Chart.yaml from a chart package `reader`, decoding the gzip
    /// stream incrementally so the whole archive is never held in memory. Only
    /// the Chart.yaml entry is read (capped by `read_capped_entry_to_string`),
    /// so peak memory is a single metadata entry rather than the full artifact.
    pub fn extract_chart_yaml_from_reader<R: Read>(reader: R) -> Result<ChartYaml> {
        let content = Self::find_capped_chart_entry(reader, "Chart.yaml")?.ok_or_else(|| {
            AppError::Validation("Chart.yaml not found in chart package".to_string())
        })?;

        serde_yaml::from_str(&content)
            .map_err(|e| AppError::Validation(format!("Invalid Chart.yaml: {}", e)))
    }

    /// Extract values.yaml from chart package (optional)
    pub fn extract_values_yaml(content: &[u8]) -> Result<Option<serde_yaml::Value>> {
        match Self::find_capped_chart_entry(content, "values.yaml")? {
            Some(content) => {
                let values: serde_yaml::Value = serde_yaml::from_str(&content)
                    .map_err(|e| AppError::Validation(format!("Invalid values.yaml: {}", e)))?;
                Ok(Some(values))
            }
            None => Ok(None),
        }
    }

    /// Locate a metadata entry (`Chart.yaml` / `values.yaml`) inside a chart
    /// `.tgz`, returning its capped contents (`None` when absent).
    ///
    /// The gzip stream is wrapped in the shared total-byte budget (#2556) so a
    /// bomb that inflates *before* the target entry — or an archive that never
    /// contains it — aborts mid-inflate instead of decompressing unbounded, and
    /// the entry-count cap bounds entry-count bombs. The matched entry is still
    /// read through the existing per-entry `MAX_METADATA_ENTRY_BYTES` cap.
    fn find_capped_chart_entry<R: Read>(reader: R, filename: &str) -> Result<Option<String>> {
        use crate::util::bounded_archive::{budgeted, max_ingest_archive_entries};

        let gz = MultiGzDecoder::new(reader);
        let mut archive = Archive::new(budgeted(gz));

        let max_entries = max_ingest_archive_entries();
        let mut entries_seen: u64 = 0;
        for entry in archive
            .entries()
            .map_err(|e| AppError::Validation(format!("Invalid chart package: {}", e)))?
        {
            let mut entry =
                entry.map_err(|e| AppError::Validation(format!("Invalid chart entry: {}", e)))?;

            entries_seen += 1;
            if entries_seen > max_entries {
                return Err(AppError::Validation(format!(
                    "Chart package contains too many entries (> {}); refusing suspected decompression bomb",
                    max_entries
                )));
            }

            let path = entry
                .path()
                .map_err(|e| AppError::Validation(format!("Invalid path in chart: {}", e)))?;

            // Chart.yaml / values.yaml is typically in <chartname>/<filename>.
            if path.ends_with(filename) {
                let content = read_capped_entry_to_string(&mut entry, filename)?;
                return Ok(Some(content));
            }
        }

        Ok(None)
    }
}

impl Default for HelmHandler {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl FormatHandler for HelmHandler {
    fn format(&self) -> RepositoryFormat {
        RepositoryFormat::Helm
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

        metadata["is_index"] = serde_json::Value::Bool(info.is_index);

        // If it's a chart package, extract Chart.yaml
        if !content.is_empty() && !info.is_index {
            if let Ok(chart_yaml) = Self::extract_chart_yaml(content) {
                metadata["chart"] = serde_json::to_value(&chart_yaml)?;
            }
        }

        Ok(metadata)
    }

    async fn validate(&self, path: &str, content: &Bytes) -> Result<()> {
        let info = Self::parse_path(path)?;

        // Skip validation for index.yaml
        if info.is_index {
            return Ok(());
        }

        // Validate chart package
        if !content.is_empty() {
            let chart_yaml = Self::extract_chart_yaml(content)?;

            // Verify name matches
            if let Some(path_name) = &info.name {
                if &chart_yaml.name != path_name {
                    return Err(AppError::Validation(format!(
                        "Chart name mismatch: filename says '{}' but Chart.yaml says '{}'",
                        path_name, chart_yaml.name
                    )));
                }
            }

            // Verify version matches
            if let Some(path_version) = &info.version {
                if &chart_yaml.version != path_version {
                    return Err(AppError::Validation(format!(
                        "Chart version mismatch: filename says '{}' but Chart.yaml says '{}'",
                        path_version, chart_yaml.version
                    )));
                }
            }

            // Validate API version
            if !chart_yaml.api_version.starts_with("v1")
                && !chart_yaml.api_version.starts_with("v2")
            {
                return Err(AppError::Validation(format!(
                    "Unsupported Chart API version: {}",
                    chart_yaml.api_version
                )));
            }
        }

        Ok(())
    }

    async fn generate_index(&self) -> Result<Option<Vec<(String, Bytes)>>> {
        // Index is generated on demand based on DB state
        Ok(None)
    }
}

/// Helm path info
#[derive(Debug)]
pub struct HelmPathInfo {
    pub name: Option<String>,
    pub version: Option<String>,
    pub is_index: bool,
    pub filename: Option<String>,
}

/// Default Helm chart apiVersion, used when an upstream index entry omits it.
///
/// Nexus-generated `index.yaml` drops `apiVersion` from every entry, which
/// would otherwise fail deserialization of the whole index (serde is
/// all-or-nothing) and leave a virtual repo unable to proxy Nexus-hosted
/// charts. Helm treats a missing apiVersion as a legacy chart, so defaulting
/// keeps parsing lenient while still emitting a valid index downstream.
fn default_chart_api_version() -> String {
    "v2".to_string()
}

/// Chart.yaml structure
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ChartYaml {
    #[serde(default = "default_chart_api_version")]
    pub api_version: String,
    pub name: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kube_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, rename = "type", skip_serializing_if = "Option::is_none")]
    pub chart_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keywords: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub home: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sources: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<Vec<ChartDependency>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainers: Option<Vec<ChartMaintainer>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<HashMap<String, String>>,
}

/// Chart dependency.
///
/// Mirrors Helm's `chart.Dependency`, which requires none of its fields.
/// `version` in particular is `omitempty` and is
/// routinely absent for a local subchart shipped inside the archive
/// (`repository: file://...`), as in charts.rancher.io (#5277). It is an
/// `Option` so that an upstream entry without it parses and is re-served
/// without an invented `version: ""`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChartDependency {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(
        default,
        rename = "import-values",
        skip_serializing_if = "Option::is_none"
    )]
    pub import_values: Option<Vec<serde_yaml::Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
}

/// Chart maintainer. Every field is `omitempty` in Helm's `chart.Maintainer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChartMaintainer {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

/// Helm repository index entry.
///
/// Only `name` and `version` (on the flattened [`ChartYaml`]) are load-bearing
/// for resolution; `urls`, `created` and `digest` default when a third-party
/// upstream omits them (#3448). This matters because an index is parsed as ONE
/// document: without the defaults a single non-conforming entry anywhere in a
/// large upstream index fails the whole parse, taking the entire repository's
/// discovery with it rather than the one chart that is malformed. Defaulting
/// does not invent data — a missing `urls` yields an empty list, which the
/// download path already treats as "not resolvable from the upstream index"
/// and answers 404, and the proxied index rebuilds URLs from name/version
/// regardless.
///
/// An entry that still cannot be read (no `name` or `version`, a `null` node,
/// a field of the wrong type) is skipped with a warning by [`HelmIndex`]
/// rather than failing the document, as Helm's own index loader does (#5277).
#[derive(Debug, Serialize, Deserialize)]
pub struct IndexEntry {
    #[serde(flatten)]
    pub chart: ChartYaml,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub created: String,
    #[serde(default)]
    pub digest: String,
}

/// Helm repository index.yaml structure.
///
/// `generated` defaults for the same reason as [`IndexEntry`]'s fields: it is
/// a timestamp nothing reads, and requiring it rejected otherwise-usable
/// upstream indexes outright (#3448). `entries` is what the document is for,
/// so it stays required: a body without it is not an index.
///
/// Entries are read one at a time: an entry that does not deserialize is
/// logged and dropped instead of failing the whole document, mirroring Helm's
/// `loadIndex`, which skips invalid chart versions with a warning (#5277). A
/// large public index is maintained by many hands, and one bad entry must not
/// make every other chart in it unreachable.
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HelmIndex {
    #[serde(default = "default_index_api_version")]
    pub api_version: String,
    #[serde(default)]
    pub generated: String,
    #[serde(deserialize_with = "deserialize_index_entries")]
    pub entries: HashMap<String, Vec<IndexEntry>>,
}

/// One element of an index's per-chart list, kept even when it is unusable so
/// that a single bad element does not fail the enclosing sequence.
struct LenientIndexEntry(std::result::Result<IndexEntry, String>);

impl<'de> Deserialize<'de> for LenientIndexEntry {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        // Buffer only this element, then type it: a type error inside the
        // element is reported here instead of aborting the whole document.
        let value = serde_yaml::Value::deserialize(deserializer)?;
        Ok(Self(
            serde_yaml::from_value::<IndexEntry>(value).map_err(|e| e.to_string()),
        ))
    }
}

fn deserialize_index_entries<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<HashMap<String, Vec<IndexEntry>>, D::Error> {
    let raw: HashMap<String, Option<Vec<LenientIndexEntry>>> = HashMap::deserialize(deserializer)?;
    Ok(raw
        .into_iter()
        .map(|(chart, versions)| {
            let versions = versions
                .unwrap_or_default()
                .into_iter()
                .filter_map(|entry| match entry.0 {
                    Ok(entry) => Some(entry),
                    Err(reason) => {
                        tracing::warn!(
                            chart = %chart,
                            reason = %reason,
                            "skipping invalid helm index entry"
                        );
                        None
                    }
                })
                .collect();
            (chart, versions)
        })
        .collect())
}

/// `apiVersion` an upstream index is assumed to declare when it omits one.
/// Matches what [`generate_index_yaml`] emits.
fn default_index_api_version() -> String {
    "v1".to_string()
}

/// Generate index.yaml content
pub fn generate_index_yaml(charts: Vec<(ChartYaml, String, String, String)>) -> Result<String> {
    // (chart, url, created, digest)
    let mut entries: HashMap<String, Vec<IndexEntry>> = HashMap::new();

    for (chart, url, created, digest) in charts {
        let entry = IndexEntry {
            chart: chart.clone(),
            urls: vec![url],
            created,
            digest,
        };

        entries.entry(chart.name.clone()).or_default().push(entry);
    }

    let index = HelmIndex {
        api_version: "v1".to_string(),
        generated: chrono::Utc::now().to_rfc3339(),
        entries,
    };

    serde_yaml::to_string(&index)
        .map_err(|e| AppError::Internal(format!("Failed to generate index.yaml: {}", e)))
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    // ---- HelmHandler::new / Default ----

    #[test]
    fn test_new_and_default() {
        let _h1 = HelmHandler::new();
        let _h2 = HelmHandler;
    }

    // ---- parse_chart_filename ----

    #[test]
    fn test_parse_chart_filename() {
        let (name, version) = HelmHandler::parse_chart_filename("nginx-1.2.3.tgz").unwrap();
        assert_eq!(name, "nginx");
        assert_eq!(version, "1.2.3");
    }

    #[test]
    fn test_parse_chart_filename_with_hyphen() {
        let (name, version) =
            HelmHandler::parse_chart_filename("my-awesome-chart-0.1.0.tgz").unwrap();
        assert_eq!(name, "my-awesome-chart");
        assert_eq!(version, "0.1.0");
    }

    #[test]
    fn test_parse_chart_filename_prerelease() {
        // rsplitn(2, '-') splits on the last '-', so "1.0.0" stays together
        // and "alpha" would need to be part of the version in the filename
        // But "chart-1.0.0" -> name="chart", version="1.0.0"
        let (name, version) = HelmHandler::parse_chart_filename("chart-1.0.0.tgz").unwrap();
        assert_eq!(name, "chart");
        assert_eq!(version, "1.0.0");
    }

    #[test]
    fn test_parse_chart_filename_no_hyphen() {
        // No hyphen means rsplitn gives only 1 part
        let result = HelmHandler::parse_chart_filename("nohyphen.tgz");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_chart_filename_version_not_starting_with_digit() {
        // "chart-alpha.tgz" -> version = "alpha" which doesn't start with digit
        let result = HelmHandler::parse_chart_filename("chart-alpha.tgz");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_chart_filename_version_empty_after_hyphen() {
        // "chart-.tgz" -> version is empty, first char check fails
        let result = HelmHandler::parse_chart_filename("chart-.tgz");
        assert!(result.is_err());
    }

    // ---- parse_chart_filename: pre-release & v-prefixed versions (#1779) ----

    #[test]
    fn test_parse_chart_filename_prerelease_suffix() {
        // Regression (#1779): a semver pre-release suffix contains its own
        // hyphen. The naive last-hyphen split truncated the version to "rc.1";
        // the version must be captured in full.
        let (name, version) = HelmHandler::parse_chart_filename("nginx-1.24.0-rc.1.tgz").unwrap();
        assert_eq!(name, "nginx");
        assert_eq!(version, "1.24.0-rc.1");
    }

    #[test]
    fn test_parse_chart_filename_prerelease_with_build_metadata() {
        let (name, version) =
            HelmHandler::parse_chart_filename("my-chart-1.0.0-alpha.1+build.5.tgz").unwrap();
        assert_eq!(name, "my-chart");
        assert_eq!(version, "1.0.0-alpha.1+build.5");
    }

    #[test]
    fn test_parse_chart_filename_v_prefixed_version() {
        // Regression (#1779): OCI-style v-prefixed tags were rejected because
        // the version did not start with a digit.
        let (name, version) =
            HelmHandler::parse_chart_filename("cert-manager-v1.14.0.tgz").unwrap();
        assert_eq!(name, "cert-manager");
        assert_eq!(version, "v1.14.0");
    }

    #[test]
    fn test_parse_chart_filename_v_prefixed_prerelease() {
        let (name, version) = HelmHandler::parse_chart_filename("nginx-v1.24.0-rc.1.tgz").unwrap();
        assert_eq!(name, "nginx");
        assert_eq!(version, "v1.24.0-rc.1");
    }

    #[test]
    fn test_parse_chart_filename_digit_leading_name_segment() {
        // A chart-name segment that merely starts with a digit (e.g. "2nd")
        // must NOT be mistaken for the version. Only a proper version token
        // (digit run ending in '.', '-', '+', or end-of-token) splits.
        let (name, version) = HelmHandler::parse_chart_filename("my-2nd-chart-1.0.0.tgz").unwrap();
        assert_eq!(name, "my-2nd-chart");
        assert_eq!(version, "1.0.0");
    }

    #[test]
    fn test_parse_path_chart_prerelease_roundtrip() {
        // The download handler relies on parse_path succeeding so it can fall
        // through to the upstream-index proxy lookup (#1779).
        let info = HelmHandler::parse_path("charts/nginx-1.24.0-rc.1.tgz").unwrap();
        assert_eq!(info.name, Some("nginx".to_string()));
        assert_eq!(info.version, Some("1.24.0-rc.1".to_string()));
        assert!(!info.is_index);
    }

    // ---- parse_path: index.yaml ----

    #[test]
    fn test_parse_path_index() {
        let info = HelmHandler::parse_path("index.yaml").unwrap();
        assert!(info.is_index);
        assert!(info.name.is_none());
        assert!(info.version.is_none());
        assert_eq!(info.filename, Some("index.yaml".to_string()));
    }

    #[test]
    fn test_parse_path_index_subdir() {
        let info = HelmHandler::parse_path("some/subdir/index.yaml").unwrap();
        assert!(info.is_index);
        assert_eq!(info.filename, Some("index.yaml".to_string()));
    }

    #[test]
    fn test_parse_path_index_leading_slash() {
        let info = HelmHandler::parse_path("/index.yaml").unwrap();
        assert!(info.is_index);
    }

    // ---- parse_path: chart package ----

    #[test]
    fn test_parse_path_chart() {
        let info = HelmHandler::parse_path("nginx-1.2.3.tgz").unwrap();
        assert_eq!(info.name, Some("nginx".to_string()));
        assert_eq!(info.version, Some("1.2.3".to_string()));
        assert!(!info.is_index);
        assert_eq!(info.filename, Some("nginx-1.2.3.tgz".to_string()));
    }

    #[test]
    fn test_parse_path_chart_in_charts_dir() {
        let info = HelmHandler::parse_path("charts/nginx-1.2.3.tgz").unwrap();
        assert_eq!(info.name, Some("nginx".to_string()));
        assert_eq!(info.version, Some("1.2.3".to_string()));
        assert!(!info.is_index);
        assert_eq!(info.filename, Some("nginx-1.2.3.tgz".to_string()));
    }

    #[test]
    fn test_parse_path_chart_leading_slash() {
        let info = HelmHandler::parse_path("/nginx-1.2.3.tgz").unwrap();
        assert_eq!(info.name, Some("nginx".to_string()));
        assert_eq!(info.version, Some("1.2.3".to_string()));
    }

    #[test]
    fn test_parse_path_chart_hyphenated_name() {
        let info = HelmHandler::parse_path("my-chart-name-2.0.0.tgz").unwrap();
        assert_eq!(info.name, Some("my-chart-name".to_string()));
        assert_eq!(info.version, Some("2.0.0".to_string()));
    }

    // ---- parse_path: invalid ----

    #[test]
    fn test_parse_path_invalid() {
        assert!(HelmHandler::parse_path("random.txt").is_err());
    }

    #[test]
    fn test_parse_path_empty() {
        assert!(HelmHandler::parse_path("").is_err());
    }

    #[test]
    fn test_parse_path_no_extension() {
        assert!(HelmHandler::parse_path("filename").is_err());
    }

    // ---- ChartYaml serde ----

    #[test]
    fn test_parse_chart_yaml() {
        let yaml = r#"
apiVersion: v2
name: nginx
version: 1.2.3
description: A Helm chart for Nginx
appVersion: "1.21.0"
keywords:
  - nginx
  - web
maintainers:
  - name: John Doe
    email: john@example.com
"#;
        let chart: ChartYaml = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(chart.name, "nginx");
        assert_eq!(chart.version, "1.2.3");
        assert_eq!(chart.api_version, "v2");
        assert_eq!(chart.app_version, Some("1.21.0".to_string()));
        assert_eq!(
            chart.description,
            Some("A Helm chart for Nginx".to_string())
        );
        assert_eq!(
            chart.keywords,
            Some(vec!["nginx".to_string(), "web".to_string()])
        );
        let maintainers = chart.maintainers.unwrap();
        assert_eq!(maintainers.len(), 1);
        assert_eq!(maintainers[0].name.as_deref(), Some("John Doe"));
        assert_eq!(maintainers[0].email, Some("john@example.com".to_string()));
    }

    #[test]
    fn test_parse_chart_yaml_v1_minimal() {
        let yaml = r#"
apiVersion: v1
name: my-chart
version: 0.1.0
"#;
        let chart: ChartYaml = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(chart.api_version, "v1");
        assert_eq!(chart.name, "my-chart");
        assert_eq!(chart.version, "0.1.0");
        assert!(chart.description.is_none());
        assert!(chart.keywords.is_none());
        assert!(chart.maintainers.is_none());
        assert!(chart.app_version.is_none());
        assert!(chart.home.is_none());
        assert!(chart.sources.is_none());
        assert!(chart.icon.is_none());
        assert!(chart.deprecated.is_none());
        assert!(chart.chart_type.is_none());
        assert!(chart.kube_version.is_none());
        assert!(chart.annotations.is_none());
    }

    #[test]
    fn test_parse_chart_yaml_full() {
        let yaml = r#"
apiVersion: v2
name: full-chart
version: 2.0.0
kubeVersion: ">=1.25.0"
description: Full featured chart
type: application
keywords:
  - test
home: https://example.com
sources:
  - https://github.com/user/repo
dependencies:
  - name: subchart
    version: "1.0.0"
    repository: https://charts.example.com
    condition: subchart.enabled
    tags:
      - frontend
    alias: sc
maintainers:
  - name: Dev
    email: dev@example.com
    url: https://dev.example.com
icon: https://example.com/icon.png
appVersion: "3.0"
deprecated: true
annotations:
  category: database
"#;
        let chart: ChartYaml = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(chart.name, "full-chart");
        assert_eq!(chart.version, "2.0.0");
        assert_eq!(chart.kube_version, Some(">=1.25.0".to_string()));
        assert_eq!(chart.chart_type, Some("application".to_string()));
        assert_eq!(chart.home, Some("https://example.com".to_string()));
        assert_eq!(
            chart.sources,
            Some(vec!["https://github.com/user/repo".to_string()])
        );
        assert_eq!(chart.icon, Some("https://example.com/icon.png".to_string()));
        assert_eq!(chart.deprecated, Some(true));

        let deps = chart.dependencies.unwrap();
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "subchart");
        assert_eq!(deps[0].version.as_deref(), Some("1.0.0"));
        assert_eq!(
            deps[0].repository,
            Some("https://charts.example.com".to_string())
        );
        assert_eq!(deps[0].condition, Some("subchart.enabled".to_string()));
        assert_eq!(deps[0].tags, Some(vec!["frontend".to_string()]));
        assert_eq!(deps[0].alias, Some("sc".to_string()));

        let m = chart.maintainers.unwrap();
        assert_eq!(m[0].url, Some("https://dev.example.com".to_string()));

        let ann = chart.annotations.unwrap();
        assert_eq!(ann.get("category"), Some(&"database".to_string()));
    }

    // ---- index.yaml serialization: omit unset optional fields (#1779) ----

    #[test]
    fn test_chart_yaml_minimal_serializes_without_nulls() {
        // Regression (#1779): a minimal chart (apiVersion/name/version only)
        // must NOT emit explicit `null` for every unset optional field, which
        // violates the ChartMuseum/Helm index.yaml convention.
        let chart = ChartYaml {
            api_version: "v2".to_string(),
            name: "mini".to_string(),
            version: "0.1.0".to_string(),
            kube_version: None,
            description: None,
            chart_type: None,
            keywords: None,
            home: None,
            sources: None,
            dependencies: None,
            maintainers: None,
            icon: None,
            app_version: None,
            deprecated: None,
            annotations: None,
        };

        let yaml = serde_yaml::to_string(&chart).unwrap();
        assert!(!yaml.contains("null"), "unexpected null in:\n{}", yaml);
        for absent in [
            "kubeVersion",
            "description",
            "type",
            "keywords",
            "home",
            "sources",
            "dependencies",
            "maintainers",
            "icon",
            "appVersion",
            "deprecated",
            "annotations",
        ] {
            assert!(
                !yaml.contains(absent),
                "field `{}` should be omitted, got:\n{}",
                absent,
                yaml
            );
        }
        // Required fields are still present.
        assert!(yaml.contains("apiVersion: v2"));
        assert!(yaml.contains("name: mini"));
        assert!(yaml.contains("version: 0.1.0"));

        // JSON serialization is also clean (used by API metadata paths).
        let json = serde_json::to_value(&chart).unwrap();
        let obj = json.as_object().unwrap();
        assert!(!obj.values().any(|v| v.is_null()));
        assert_eq!(obj.len(), 3);
    }

    #[test]
    fn test_chart_maintainer_minimal_serializes_without_nulls() {
        let m = ChartMaintainer {
            name: Some("Dev".to_string()),
            email: None,
            url: None,
        };
        let yaml = serde_yaml::to_string(&m).unwrap();
        assert!(!yaml.contains("null"), "unexpected null in:\n{}", yaml);
        assert!(!yaml.contains("email"));
        assert!(!yaml.contains("url"));
        assert!(yaml.contains("name: Dev"));
    }

    #[test]
    fn test_chart_dependency_minimal_serializes_without_nulls() {
        let dep = ChartDependency {
            name: "dep".to_string(),
            version: Some("1.0.0".to_string()),
            repository: None,
            condition: None,
            tags: None,
            import_values: None,
            alias: None,
        };
        let yaml = serde_yaml::to_string(&dep).unwrap();
        assert!(!yaml.contains("null"), "unexpected null in:\n{}", yaml);
        for absent in ["repository", "condition", "tags", "import-values", "alias"] {
            assert!(
                !yaml.contains(absent),
                "field `{}` should be omitted",
                absent
            );
        }
    }

    // ---- ChartDependency serde ----

    #[test]
    fn test_chart_dependency_minimal() {
        let yaml = r#"
name: dep
version: "1.0.0"
"#;
        let dep: ChartDependency = serde_yaml::from_str(yaml).unwrap();
        assert_eq!(dep.name, "dep");
        assert_eq!(dep.version.as_deref(), Some("1.0.0"));
        assert!(dep.repository.is_none());
        assert!(dep.condition.is_none());
        assert!(dep.tags.is_none());
        assert!(dep.import_values.is_none());
        assert!(dep.alias.is_none());
    }

    // ---- extract_chart_yaml: error cases ----

    #[test]
    fn test_extract_chart_yaml_invalid_bytes() {
        let result = HelmHandler::extract_chart_yaml(b"not gzip");
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_chart_yaml_empty() {
        let result = HelmHandler::extract_chart_yaml(b"");
        assert!(result.is_err());
    }

    // ---- extract_values_yaml: error cases ----

    #[test]
    fn test_extract_values_yaml_invalid_bytes() {
        let result = HelmHandler::extract_values_yaml(b"not gzip");
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_values_yaml_empty() {
        let result = HelmHandler::extract_values_yaml(b"");
        assert!(result.is_err());
    }

    // ---- generate_index_yaml ----

    #[test]
    fn test_generate_index_yaml_empty() {
        let yaml_str = generate_index_yaml(vec![]).unwrap();
        let index: HelmIndex = serde_yaml::from_str(&yaml_str).unwrap();
        assert_eq!(index.api_version, "v1");
        assert!(index.entries.is_empty());
    }

    #[test]
    fn test_generate_index_yaml_single_chart() {
        let chart = ChartYaml {
            api_version: "v2".to_string(),
            name: "nginx".to_string(),
            version: "1.0.0".to_string(),
            kube_version: None,
            description: Some("Test chart".to_string()),
            chart_type: None,
            keywords: None,
            home: None,
            sources: None,
            dependencies: None,
            maintainers: None,
            icon: None,
            app_version: None,
            deprecated: None,
            annotations: None,
        };

        let yaml_str = generate_index_yaml(vec![(
            chart,
            "https://example.com/charts/nginx-1.0.0.tgz".to_string(),
            "2024-01-01T00:00:00Z".to_string(),
            "sha256:abc123".to_string(),
        )])
        .unwrap();

        let index: HelmIndex = serde_yaml::from_str(&yaml_str).unwrap();
        assert_eq!(index.api_version, "v1");
        assert!(index.entries.contains_key("nginx"));
        let entries = &index.entries["nginx"];
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].chart.name, "nginx");
        assert_eq!(entries[0].chart.version, "1.0.0");
        assert_eq!(
            entries[0].urls,
            vec!["https://example.com/charts/nginx-1.0.0.tgz"]
        );
        assert_eq!(entries[0].digest, "sha256:abc123");
    }

    #[test]
    fn test_generate_index_yaml_multiple_versions() {
        let make_chart = |version: &str| ChartYaml {
            api_version: "v2".to_string(),
            name: "nginx".to_string(),
            version: version.to_string(),
            kube_version: None,
            description: None,
            chart_type: None,
            keywords: None,
            home: None,
            sources: None,
            dependencies: None,
            maintainers: None,
            icon: None,
            app_version: None,
            deprecated: None,
            annotations: None,
        };

        let yaml_str = generate_index_yaml(vec![
            (
                make_chart("1.0.0"),
                "https://example.com/nginx-1.0.0.tgz".to_string(),
                "2024-01-01T00:00:00Z".to_string(),
                "aaa".to_string(),
            ),
            (
                make_chart("2.0.0"),
                "https://example.com/nginx-2.0.0.tgz".to_string(),
                "2024-06-01T00:00:00Z".to_string(),
                "bbb".to_string(),
            ),
        ])
        .unwrap();

        let index: HelmIndex = serde_yaml::from_str(&yaml_str).unwrap();
        assert_eq!(index.entries["nginx"].len(), 2);
    }

    #[test]
    fn test_generate_index_yaml_multiple_charts() {
        let make_chart = |name: &str, version: &str| ChartYaml {
            api_version: "v2".to_string(),
            name: name.to_string(),
            version: version.to_string(),
            kube_version: None,
            description: None,
            chart_type: None,
            keywords: None,
            home: None,
            sources: None,
            dependencies: None,
            maintainers: None,
            icon: None,
            app_version: None,
            deprecated: None,
            annotations: None,
        };

        let yaml_str = generate_index_yaml(vec![
            (
                make_chart("nginx", "1.0.0"),
                "url1".to_string(),
                "time1".to_string(),
                "d1".to_string(),
            ),
            (
                make_chart("redis", "2.0.0"),
                "url2".to_string(),
                "time2".to_string(),
                "d2".to_string(),
            ),
        ])
        .unwrap();

        let index: HelmIndex = serde_yaml::from_str(&yaml_str).unwrap();
        assert!(index.entries.contains_key("nginx"));
        assert!(index.entries.contains_key("redis"));
    }

    // ---- HelmIndex serde ----

    #[test]
    fn test_helm_index_roundtrip() {
        let index = HelmIndex {
            api_version: "v1".to_string(),
            generated: "2024-01-01T00:00:00Z".to_string(),
            entries: HashMap::new(),
        };
        let yaml = serde_yaml::to_string(&index).unwrap();
        let parsed: HelmIndex = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(parsed.api_version, "v1");
        assert!(parsed.entries.is_empty());
    }

    // ---- IndexEntry serde ----

    #[test]
    fn test_index_entry_roundtrip() {
        let entry = IndexEntry {
            chart: ChartYaml {
                api_version: "v2".to_string(),
                name: "test".to_string(),
                version: "1.0.0".to_string(),
                kube_version: None,
                description: None,
                chart_type: None,
                keywords: None,
                home: None,
                sources: None,
                dependencies: None,
                maintainers: None,
                icon: None,
                app_version: None,
                deprecated: None,
                annotations: None,
            },
            urls: vec!["https://example.com/test-1.0.0.tgz".to_string()],
            created: "2024-01-01T00:00:00Z".to_string(),
            digest: "sha256:abc".to_string(),
        };
        let yaml = serde_yaml::to_string(&entry).unwrap();
        let parsed: IndexEntry = serde_yaml::from_str(&yaml).unwrap();
        assert_eq!(parsed.chart.name, "test");
        assert_eq!(parsed.urls.len(), 1);
        assert_eq!(parsed.digest, "sha256:abc");
    }

    /// Nexus-generated index.yaml omits `apiVersion` from every entry. The
    /// whole index must still parse (serde is all-or-nothing) with apiVersion
    /// defaulted, otherwise a virtual repo cannot proxy Nexus-hosted charts.
    #[test]
    fn test_index_entry_without_api_version_defaults() {
        let nexus_style = r#"
apiVersion: v1
generated: "2024-01-01T00:00:00Z"
entries:
  mychart:
    - name: mychart
      version: 1.2.3
      created: "2024-01-01T00:00:00Z"
      digest: sha256:deadbeef
      urls:
        - https://nexus.example/repository/helm/mychart-1.2.3.tgz
"#;
        let index: HelmIndex = serde_yaml::from_str(nexus_style).unwrap();
        let entry = &index.entries["mychart"][0];
        assert_eq!(entry.chart.api_version, "v2");
        assert_eq!(entry.chart.version, "1.2.3");
        assert_eq!(entry.urls.len(), 1);
    }

    /// #5277: an entry shaped like charts.rancher.io's `epinio` (a local
    /// subchart shipped inside the archive, `repository: file://...`, no
    /// `version`). Helm's `Dependency.version` is `omitempty`, so this is a
    /// valid index and must parse, and the dependency must re-serialize without
    /// an invented `version: ""` or `version: null`.
    const RANCHER_STYLE_INDEX: &str = r#"
apiVersion: v1
generated: "2025-06-01T00:00:00Z"
entries:
  epinio:
    - annotations:
        catalog.cattle.io/display-name: Epinio
      apiVersion: v2
      appVersion: v1.10.0
      created: "2024-06-01T00:00:00Z"
      dependencies:
        - condition: global.dex.enabled
          name: dex
          repository: file://./charts/dex
          tags:
            - dex
        - condition: global.s3.enabled
          name: minio
          repository: file://./charts/minio
      description: The developer platform for Kubernetes
      digest: 4f5c0c8a3b
      icon: https://example.invalid/epinio.svg
      maintainers:
        - email: team@example.invalid
          name: Epinio
      name: epinio
      urls:
        - assets/epinio/epinio-103.0.2+up1.10.0.tgz
      version: 103.0.2+up1.10.0
  rancher-backup:
    - apiVersion: v2
      created: "2024-06-01T00:00:00Z"
      digest: 0a1b2c
      name: rancher-backup
      urls:
        - assets/rancher-backup/rancher-backup-105.0.0+up6.0.0.tgz
      version: 105.0.0+up6.0.0
"#;

    #[test]
    fn test_index_dependency_without_version_parses_5277() {
        let index: HelmIndex = serde_yaml::from_str(RANCHER_STYLE_INDEX)
            .expect("a dependency without `version` is valid Helm and must not fail the index");
        assert_eq!(index.entries["rancher-backup"].len(), 1);
        let epinio = &index.entries["epinio"][0];
        let deps = epinio.chart.dependencies.as_ref().unwrap();
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].name, "dex");
        assert_eq!(deps[0].version, None);
        assert_eq!(deps[0].repository.as_deref(), Some("file://./charts/dex"));

        // Re-serialization keeps the dependency as the upstream wrote it.
        let yaml = serde_yaml::to_string(&index).unwrap();
        let reparsed: serde_yaml::Value = serde_yaml::from_str(&yaml).unwrap();
        let dep0 = &reparsed["entries"]["epinio"][0]["dependencies"][0];
        assert!(
            dep0.get("version").is_none(),
            "no `version` may be invented on re-serialization, got:\n{yaml}"
        );
        assert!(!yaml.contains("null"), "unexpected null in:\n{yaml}");
    }

    /// #5277: Helm's `Maintainer.name` is `omitempty` too.
    #[test]
    fn test_index_maintainer_without_name_parses_5277() {
        let yaml = r#"
apiVersion: v1
entries:
  c:
    - apiVersion: v2
      name: c
      version: 1.0.0
      maintainers:
        - email: ops@example.invalid
"#;
        let index: HelmIndex = serde_yaml::from_str(yaml).expect("maintainer name is optional");
        let m = &index.entries["c"][0].chart.maintainers.as_ref().unwrap()[0];
        assert_eq!(m.name, None);
        let out = serde_yaml::to_string(&index).unwrap();
        assert!(!out.contains("null"), "unexpected null in:\n{out}");
        assert!(!out.contains("name: ''"), "no name invented in:\n{out}");
    }

    /// #5277: Helm's index loader skips an entry it cannot use with a
    /// warning instead of rejecting the whole repository. One malformed entry
    /// must not take the other charts down with it.
    #[test]
    fn test_index_invalid_entry_is_skipped_not_fatal_5277() {
        let yaml = r#"
apiVersion: v1
entries:
  good:
    - apiVersion: v2
      name: good
      version: 1.0.0
    - apiVersion: v2
      name: good
    - null
    - apiVersion: v2
      name: good
      version: 2.0.0
      dependencies:
        - null
    - apiVersion: v2
      name: good
      version: 3.0.0
      keywords: { not: a-list }
  empty: null
  other:
    - apiVersion: v2
      name: other
      version: 0.1.0
"#;
        let index: HelmIndex = serde_yaml::from_str(yaml).expect("bad entries are skipped");
        let good: Vec<_> = index.entries["good"]
            .iter()
            .map(|e| e.chart.version.as_str())
            .collect();
        assert_eq!(good, ["1.0.0"]);
        assert!(index.entries["empty"].is_empty());
        assert_eq!(index.entries["other"].len(), 1);
    }

    /// The document itself must still be an index: a body with no
    /// `entries` (an error page, a JSON error object) stays a parse error
    /// rather than becoming an empty index.
    #[test]
    fn test_index_without_entries_is_still_rejected_5277() {
        assert!(serde_yaml::from_str::<HelmIndex>("error: not found\n").is_err());
        assert!(serde_yaml::from_str::<HelmIndex>("entries: [1, 2]\n").is_err());
    }

    // ---- decompression-bomb cap (issue #1806) ----

    /// Build a gzip-compressed tar (`.tgz`) containing a single file at
    /// `path` whose contents are `body`. Used to construct both a legitimate
    /// chart and an oversized "bomb" entry.
    fn build_tgz(path: &str, body: &[u8]) -> Vec<u8> {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;
        let mut tar_buf = Vec::new();
        {
            let mut builder = tar::Builder::new(&mut tar_buf);
            let mut header = tar::Header::new_gnu();
            header.set_size(body.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, path, body).unwrap();
            builder.finish().unwrap();
        }
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        encoder.write_all(&tar_buf).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn test_extract_chart_yaml_normal_chart_parses() {
        let body = b"apiVersion: v2\nname: nginx\nversion: 1.2.3\n";
        let tgz = build_tgz("nginx/Chart.yaml", body);
        let chart = HelmHandler::extract_chart_yaml(&tgz).unwrap();
        assert_eq!(chart.name, "nginx");
        assert_eq!(chart.version, "1.2.3");
    }

    #[test]
    fn test_extract_chart_yaml_oversized_entry_rejected() {
        // A Chart.yaml entry that inflates well past the per-entry cap is a
        // decompression bomb and must be rejected BEFORE buffering it all.
        let oversized = vec![b'A'; (MAX_METADATA_ENTRY_BYTES + 1024) as usize];
        let tgz = build_tgz("bomb/Chart.yaml", &oversized);
        // The compressed payload is tiny (highly repetitive), proving the cap
        // bounds the decompressed size, not the request body.
        assert!(tgz.len() < 64 * 1024);

        let err = HelmHandler::extract_chart_yaml(&tgz).unwrap_err();
        match err {
            AppError::Validation(msg) => {
                assert!(
                    msg.contains("exceeds maximum allowed size"),
                    "unexpected error: {msg}"
                );
            }
            other => panic!("expected Validation error, got {other:?}"),
        }
    }

    #[test]
    fn test_extract_values_yaml_oversized_entry_rejected() {
        let oversized = vec![b'A'; (MAX_METADATA_ENTRY_BYTES + 1024) as usize];
        let tgz = build_tgz("bomb/values.yaml", &oversized);
        let err = HelmHandler::extract_values_yaml(&tgz).unwrap_err();
        match err {
            AppError::Validation(msg) => {
                assert!(
                    msg.contains("exceeds maximum allowed size"),
                    "unexpected error: {msg}"
                );
            }
            other => panic!("expected Validation error, got {other:?}"),
        }
    }

    /// Build a `.tgz` containing multiple named entries (each a regular file).
    fn build_multi_tgz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        use flate2::{write::GzEncoder, Compression};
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
        let mut encoder = GzEncoder::new(Vec::new(), Compression::best());
        std::io::Write::write_all(&mut encoder, &tar_buf).unwrap();
        encoder.finish().unwrap()
    }

    /// #2556: a chart whose entries inflate past the total-byte budget *before*
    /// Chart.yaml is reached must be rejected mid-inflate, not decompressed
    /// unbounded. Drive it through the shared `_limited` seam with a tiny budget
    /// so the fixture stays small.
    #[test]
    fn test_extract_chart_yaml_pre_target_inflation_rejected_2556() {
        use crate::util::bounded_archive::read_metadata_from_tar_gz_limited;
        let filler = vec![0u8; 1024 * 1024];
        let tgz = build_multi_tgz(&[
            ("chart/big.bin", &filler[..]),
            ("chart/Chart.yaml", b"apiVersion: v2\nname: n\nversion: 1"),
        ]);
        // Tiny total budget: the 1 MiB filler entry (walked before Chart.yaml)
        // trips the budget.
        let out = read_metadata_from_tar_gz_limited(
            &tgz[..],
            |p| p.ends_with("Chart.yaml"),
            4096,
            10_000,
            4 * 1024 * 1024,
        );
        assert!(out.is_err(), "pre-target inflation past budget must reject");
    }

    /// #2556: the real extractor rejects a many-entry chart via the entry-count
    /// cap. Build far more than the cap would allow at test scale by asserting
    /// the shared cap is enforced through the seam.
    #[test]
    fn test_extract_chart_yaml_entry_count_cap_2556() {
        use crate::util::bounded_archive::read_metadata_from_tar_gz_limited;
        let mut entries: Vec<(String, Vec<u8>)> = (0..40)
            .map(|i| (format!("chart/f{i}"), vec![b'a']))
            .collect();
        entries.push((
            "chart/Chart.yaml".to_string(),
            b"apiVersion: v2\nname: n\nversion: 1".to_vec(),
        ));
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        let tgz = build_multi_tgz(&refs);
        let out = read_metadata_from_tar_gz_limited(
            &tgz[..],
            |p| p.ends_with("Chart.yaml"),
            64 * 1024 * 1024,
            10,
            4 * 1024 * 1024,
        );
        assert!(out.is_err(), "entry-count breach must reject");
    }

    /// Regression: a normal chart still parses through the hardened path.
    #[test]
    fn test_extract_chart_yaml_normal_after_hardening_2556() {
        let tgz = build_multi_tgz(&[
            ("nginx/values.yaml", b"replicaCount: 1\n"),
            (
                "nginx/Chart.yaml",
                b"apiVersion: v2\nname: nginx\nversion: 9.9.9\n",
            ),
        ]);
        let chart = HelmHandler::extract_chart_yaml(&tgz).unwrap();
        assert_eq!(chart.name, "nginx");
        assert_eq!(chart.version, "9.9.9");
        let values = HelmHandler::extract_values_yaml(&tgz).unwrap();
        assert!(values.is_some());
    }
}
