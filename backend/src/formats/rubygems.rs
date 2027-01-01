//! RubyGems format handler.
//!
//! Implements RubyGems repository for Ruby gems.
//! Supports parsing .gem files and generating gem indices.

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

use crate::error::{AppError, Result};
use crate::formats::FormatHandler;
use crate::models::repository::RepositoryFormat;

/// RubyGems format handler
pub struct RubygemsHandler;

impl RubygemsHandler {
    pub fn new() -> Self {
        Self
    }

    /// Parse RubyGems path
    /// Formats:
    ///   gems/<name>-<version>.gem           - Gem package
    ///   quick/Marshal.4.8/<name>-<version>.gemspec.rz  - Quick index
    ///   specs.4.8.gz                        - Specs index
    ///   latest_specs.4.8.gz                 - Latest specs index
    ///   prerelease_specs.4.8.gz             - Prerelease specs index
    ///   api/v1/gems/<name>.json             - Gem info (JSON API)
    ///   api/v1/versions/<name>.json         - Gem versions
    ///   api/v1/dependencies                 - Dependencies query
    pub fn parse_path(path: &str) -> Result<RubygemsPathInfo> {
        let path = path.trim_start_matches('/');

        // Specs indices
        if path.ends_with("specs.4.8.gz") || path.ends_with("specs.4.8") {
            let is_latest = path.contains("latest_");
            let is_prerelease = path.contains("prerelease_");
            return Ok(RubygemsPathInfo {
                name: None,
                version: None,
                platform: None,
                operation: if is_latest {
                    RubygemsOperation::LatestSpecs
                } else if is_prerelease {
                    RubygemsOperation::PrereleaseSpecs
                } else {
                    RubygemsOperation::Specs
                },
            });
        }

        // Gem package
        if path.ends_with(".gem") {
            let filename = path.rsplit('/').next().unwrap_or(path);
            let (name, version, platform) = Self::parse_gem_filename(filename)?;
            return Ok(RubygemsPathInfo {
                name: Some(name),
                version: Some(version),
                platform,
                operation: RubygemsOperation::Gem,
            });
        }

        // Quick index
        if path.contains("quick/Marshal") && path.ends_with(".gemspec.rz") {
            let filename = path.rsplit('/').next().unwrap_or(path);
            let gemspec_name = filename.trim_end_matches(".gemspec.rz");
            let (name, version, platform) = Self::parse_gemspec_name(gemspec_name)?;
            return Ok(RubygemsPathInfo {
                name: Some(name),
                version: Some(version),
                platform,
                operation: RubygemsOperation::QuickIndex,
            });
        }

        // API endpoints
        if path.starts_with("api/v1/") {
            if path.starts_with("api/v1/gems/") {
                let name = path
                    .trim_start_matches("api/v1/gems/")
                    .trim_end_matches(".json");
                return Ok(RubygemsPathInfo {
                    name: Some(name.to_string()),
                    version: None,
                    platform: None,
                    operation: RubygemsOperation::GemInfo,
                });
            }

            if path.starts_with("api/v1/versions/") {
                let name = path
                    .trim_start_matches("api/v1/versions/")
                    .trim_end_matches(".json");
                return Ok(RubygemsPathInfo {
                    name: Some(name.to_string()),
                    version: None,
                    platform: None,
                    operation: RubygemsOperation::Versions,
                });
            }

            if path.starts_with("api/v1/dependencies") {
                return Ok(RubygemsPathInfo {
                    name: None,
                    version: None,
                    platform: None,
                    operation: RubygemsOperation::Dependencies,
                });
            }
        }

        Err(AppError::Validation(format!(
            "Invalid RubyGems path: {}",
            path
        )))
    }

    /// Parse gem filename
    /// Format: <name>-<version>(-<platform>)?.gem
    fn parse_gem_filename(filename: &str) -> Result<(String, String, Option<String>)> {
        let name = filename.trim_end_matches(".gem");
        Self::parse_gemspec_name(name)
    }

    /// Parse gemspec name (also used for gem filename without extension)
    fn parse_gemspec_name(name: &str) -> Result<(String, String, Option<String>)> {
        let parts: Vec<&str> = name.split('-').collect();
        let invalid = || AppError::Validation(format!("Invalid gem name format: {}", name));

        // #4645: a gem name may itself contain a hyphen-digit segment
        // (`qa-gem-2`), so the version starts at the LAST qualifying boundary,
        // not the first. See `gem_version_start`.
        let start = gem_version_start(&parts).ok_or_else(invalid)?;
        let (name_parts, version_parts) = parts.split_at(start);

        let gem_name = name_parts.join("-");

        // Check for platform (e.g., "java", "x86_64-linux")
        // Platform can span multiple parts (e.g., "x86_64-linux" = ["x86_64", "linux"])
        let (version, platform) = if version_parts.len() > 1 {
            // Try joining last N parts to check for known platforms
            let mut platform_found = None;
            for n in (1..=std::cmp::min(3, version_parts.len() - 1)).rev() {
                let candidate = version_parts[version_parts.len() - n..].join("-");
                if Self::is_platform(&candidate) {
                    platform_found = Some((n, candidate));
                    break;
                }
            }

            if let Some((n, platform)) = platform_found {
                let version = version_parts[..version_parts.len() - n].join("-");
                (version, Some(platform))
            } else {
                (version_parts.join("-"), None)
            }
        } else {
            (version_parts.join("-"), None)
        };

        Ok((gem_name, version, platform))
    }

    /// Check if a string looks like a platform
    fn is_platform(s: &str) -> bool {
        let known_platforms = [
            "ruby",
            "java",
            "jruby",
            "mswin32",
            "mswin64",
            "mingw32",
            "mingw64",
            "x86-mingw32",
            "x64-mingw32",
            "x86_64-linux",
            "x86-linux",
            "aarch64-linux",
            "arm64-darwin",
            "x86_64-darwin",
        ];

        // Check known platforms
        if known_platforms.iter().any(|&p| s == p || s.contains(p)) {
            return true;
        }

        // Check pattern: arch-os
        if s.contains('-') && !s.chars().next().unwrap_or('_').is_ascii_digit() {
            return true;
        }

        false
    }

    /// Extract gemspec from .gem file
    /// .gem files are tar archives containing metadata.gz and data.tar.gz
    ///
    /// The outer `.gem` is a plain tar; the `metadata.gz` entry is read bounded
    /// by the entry-count + per-entry caps, then gzip-decompressed bounded by the
    /// per-metadata-entry cap so a gem bomb aborts mid-inflate (#2556).
    /// Previously the `read_to_end(metadata.gz)` and the `GzDecoder`
    /// `read_to_string` were both unbounded.
    pub fn extract_gemspec(content: &[u8]) -> Result<GemSpec> {
        let compressed = crate::util::bounded_archive::read_metadata_from_tar(content, |path| {
            path.to_string_lossy() == "metadata.gz"
        })?
        .ok_or_else(|| AppError::Validation("metadata.gz not found in gem file".to_string()))?;

        let yaml = crate::util::bounded_archive::decompress_gz_capped(
            &compressed[..],
            crate::util::bounded_archive::MAX_INGEST_METADATA_ENTRY_BYTES,
            "gem metadata",
        )?;
        let yaml_content = String::from_utf8(yaml)
            .map_err(|e| AppError::Validation(format!("Failed to decompress metadata: {}", e)))?;

        Self::parse_gemspec_yaml(&yaml_content)
    }

    /// Parse gemspec YAML content
    pub fn parse_gemspec_yaml(content: &str) -> Result<GemSpec> {
        // Ruby's gemspec format uses YAML with custom tags like !ruby/object:Gem::Version.
        // The version field is structured as:
        //   version: !ruby/object:Gem::Version
        //     version: 1.0.0
        // We use indentation level to distinguish top-level fields from nested ones.
        let mut gemspec = GemSpec::default();
        let mut expect_nested_version = false;

        for raw_line in content.lines() {
            let indent = raw_line.len() - raw_line.trim_start().len();
            let line = raw_line.trim();

            if line.is_empty() || line.starts_with("---") || line.starts_with('#') {
                continue;
            }

            // Top-level fields have 0 indent in gemspec YAML
            if indent == 0 {
                expect_nested_version = false;
                if let Some(rest) = line.strip_prefix("name:") {
                    gemspec.name = rest.trim().trim_matches('"').to_string();
                } else if let Some(rest) = line.strip_prefix("version:") {
                    let trimmed = rest.trim().trim_matches('"').trim_matches('\'');
                    if trimmed.starts_with("!ruby/") {
                        expect_nested_version = true;
                    } else if !trimmed.is_empty() {
                        gemspec.version = trimmed.to_string();
                    }
                } else if let Some(rest) = line.strip_prefix("platform:") {
                    let platform = rest.trim().trim_matches('"');
                    if platform != "ruby" && !platform.is_empty() {
                        gemspec.platform = Some(platform.to_string());
                    }
                } else if let Some(rest) = line.strip_prefix("summary:") {
                    gemspec.summary = Some(rest.trim().trim_matches('"').to_string());
                } else if let Some(rest) = line.strip_prefix("description:") {
                    gemspec.description = Some(rest.trim().trim_matches('"').to_string());
                } else if let Some(rest) = line.strip_prefix("homepage:") {
                    gemspec.homepage = Some(rest.trim().trim_matches('"').to_string());
                } else if let Some(rest) = line.strip_prefix("license:") {
                    gemspec.license = Some(rest.trim().trim_matches('"').to_string());
                }
            } else if expect_nested_version && gemspec.version.is_empty() {
                // Indented line right after "version: !ruby/object:Gem::Version"
                if let Some(rest) = line.strip_prefix("version:") {
                    let ver = rest.trim().trim_matches('"').trim_matches('\'');
                    if !ver.is_empty() {
                        gemspec.version = ver.to_string();
                        expect_nested_version = false;
                    }
                }
            }
        }

        if gemspec.name.is_empty() {
            return Err(AppError::Validation(
                "Gemspec missing name field".to_string(),
            ));
        }

        parse_gemspec_details(content, &mut gemspec);

        Ok(gemspec)
    }
}

/// Render a YAML scalar (string or number) that carries a gem version.
fn yaml_scalar_to_string(v: &serde_yaml::Value) -> Option<String> {
    match v {
        serde_yaml::Value::String(s) => Some(s.clone()),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Is `rest` (which begins with a `|` or `>`) a YAML block-scalar header, i.e.
/// `|`/`>` optionally followed by indentation/chomping indicators and then only
/// whitespace or a comment? Used to skip literal block-scalar bodies (e.g. a
/// multi-line `description:` with markdown `*` bullets) during the anchor scan.
/// A value like `>= 1.0` is deliberately *not* a header.
fn is_block_scalar_header(rest: &[u8]) -> bool {
    let mut j = 1;
    while j < rest.len() && (rest[j].is_ascii_digit() || rest[j] == b'+' || rest[j] == b'-') {
        j += 1;
    }
    while j < rest.len() {
        match rest[j] {
            b' ' | b'\t' => j += 1,
            b'#' => return true,
            _ => return false,
        }
    }
    true
}

/// Cheaply detect whether YAML `content` uses anchors (`&name`), aliases
/// (`*name`), or merge keys (`<<`) as *structural* indicators.
///
/// serde_yaml 0.9 is libyaml-backed and expands aliases with no bound, so an
/// anchor/alias "billion laughs" bomb only a few KB in size (well under the
/// 8 MiB `MAX_INGEST_METADATA_ENTRY_BYTES` cap) can expand to gigabytes of nodes
/// during parse — even through fields we deserialize as ignored, since aliases
/// are resolved before a value is discarded — pinning a tokio worker's CPU and
/// memory synchronously on the async push path. A machine-generated `gem build`
/// `metadata.gz` for a `Gem::Specification` never uses anchors/aliases/merge
/// keys, so rejecting any input that does costs nothing legitimate and is a
/// guaranteed stop: with no aliases, parse cost is linear in the (capped) input.
///
/// The scan tracks single/double-quote state and block-scalar bodies so a
/// literal `&`/`*`/`<<` inside a scalar *value* is not a false positive. Per the
/// YAML spec a *plain* scalar can never begin with `&` or `*`, so an anchor or
/// alias indicator is exactly a `&`/`*` at a node-start position outside quotes.
fn yaml_uses_anchors_or_aliases(content: &str) -> bool {
    #[derive(Clone, Copy, PartialEq)]
    enum Quote {
        None,
        Single,
        Double,
    }

    let mut quote = Quote::None;
    // `Some(indent)` while inside a `|`/`>` block scalar whose parent key sits at
    // column `indent`; more-indented lines are literal text, not structure.
    let mut block_scalar_parent: Option<usize> = None;

    for line in content.lines() {
        let bytes = line.as_bytes();
        let mut i = 0usize;

        // Finish a quoted scalar that opened on a previous physical line (YAML
        // wraps long double-quoted scalars). Nothing here can be an indicator.
        if quote != Quote::None {
            while i < bytes.len() {
                let c = bytes[i];
                match quote {
                    Quote::Single => {
                        if c == b'\'' {
                            if bytes.get(i + 1) == Some(&b'\'') {
                                i += 2;
                                continue;
                            }
                            quote = Quote::None;
                            i += 1;
                            break;
                        }
                    }
                    Quote::Double => {
                        if c == b'\\' {
                            i += 2;
                            continue;
                        }
                        if c == b'"' {
                            quote = Quote::None;
                            i += 1;
                            break;
                        }
                    }
                    Quote::None => break,
                }
                i += 1;
            }
            if quote != Quote::None {
                continue; // scalar still open; whole line is literal text
            }
        }

        // Skip block-scalar body lines (only meaningful at a fresh line start).
        if i == 0 {
            if let Some(parent) = block_scalar_parent {
                let indent = line.len() - line.trim_start().len();
                if line.trim().is_empty() || indent > parent {
                    continue;
                }
                block_scalar_parent = None;
            }
        }

        // Resuming mid-value (after a closed multi-line quote) is not node start.
        let mut at_node_start = i == 0;

        while i < bytes.len() {
            let c = bytes[i];
            match c {
                b' ' | b'\t' => i += 1,
                b'#' => break, // comment to end of line
                b'\'' => {
                    at_node_start = false;
                    i += 1;
                    loop {
                        if i >= bytes.len() {
                            quote = Quote::Single;
                            break;
                        }
                        if bytes[i] == b'\'' {
                            if bytes.get(i + 1) == Some(&b'\'') {
                                i += 2;
                                continue;
                            }
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                }
                b'"' => {
                    at_node_start = false;
                    i += 1;
                    loop {
                        if i >= bytes.len() {
                            quote = Quote::Double;
                            break;
                        }
                        if bytes[i] == b'\\' {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == b'"' {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                }
                b'&' | b'*' if at_node_start => return true,
                b'<' if at_node_start && bytes.get(i + 1) == Some(&b'<') => return true,
                b'|' | b'>' if at_node_start && is_block_scalar_header(&bytes[i..]) => {
                    let indent = line.len() - line.trim_start().len();
                    block_scalar_parent = Some(indent);
                    break;
                }
                b'-' if at_node_start && (i + 1 >= bytes.len() || bytes[i + 1] == b' ') => {
                    // block sequence entry "- "; the entry's value begins a node
                    i += 1;
                }
                b':' if i + 1 >= bytes.len() || bytes[i + 1] == b' ' || bytes[i + 1] == b'\t' => {
                    at_node_start = true;
                    i += 1;
                }
                b',' | b'[' | b'{' => {
                    at_node_start = true;
                    i += 1;
                }
                _ => {
                    at_node_start = false;
                    i += 1;
                }
            }
        }
    }
    false
}

/// Read structured fields from the tagged YAML emitted by `gem build`.
fn parse_gemspec_details(content: &str, gemspec: &mut GemSpec) {
    // Fail closed on anchor/alias/merge-key YAML before handing it to
    // serde_yaml: it has no alias-expansion bound, so a tiny "billion laughs"
    // bomb would otherwise pin a tokio worker on the async push path. Real
    // `gem build` metadata does not use these for the selected fields.
    if yaml_uses_anchors_or_aliases(content) {
        return;
    }

    #[derive(serde::Deserialize, Default)]
    struct YReq {
        #[serde(default)]
        requirements: Vec<Vec<serde_yaml::Value>>,
    }
    impl YReq {
        fn render(&self) -> String {
            // `requirements` is a list of [operator, Gem::Version] pairs.
            self.requirements
                .iter()
                .filter_map(|pair| {
                    let op = pair.first()?.as_str()?;
                    let version = pair.get(1)?;
                    let version = version
                        .get("version")
                        .and_then(yaml_scalar_to_string)
                        .or_else(|| yaml_scalar_to_string(version))?;
                    Some(format!("{op} {version}"))
                })
                .collect::<Vec<_>>()
                .join(", ")
        }
    }
    #[derive(serde::Deserialize)]
    struct YDep {
        name: String,
        #[serde(default)]
        requirement: YReq,
        #[serde(rename = "type", default)]
        dep_type: Option<String>,
    }
    // Decode fields independently. A publisher using a scalar contact field
    // must not erase unrelated version constraints or runtime dependencies.
    #[derive(serde::Deserialize, Default)]
    #[serde(default)]
    struct YSpec {
        dependencies: serde_yaml::Value,
        authors: serde_yaml::Value,
        email: serde_yaml::Value,
        licenses: serde_yaml::Value,
        required_ruby_version: serde_yaml::Value,
    }
    fn strings(value: serde_yaml::Value) -> Option<Vec<String>> {
        match value {
            serde_yaml::Value::Null => None,
            serde_yaml::Value::String(single) => Some(vec![single]),
            other => serde_yaml::from_value(other).ok(),
        }
    }

    let Ok(spec) = serde_yaml::from_str::<YSpec>(content) else {
        return;
    };
    gemspec.authors = strings(spec.authors);
    gemspec.email = serde_yaml::from_value(spec.email).ok();
    gemspec.licenses = strings(spec.licenses);
    gemspec.required_ruby_version = match spec.required_ruby_version {
        serde_yaml::Value::String(req) => Some(req),
        other => serde_yaml::from_value::<YReq>(other)
            .ok()
            .map(|req| req.render()),
    }
    .filter(|req| !req.trim().is_empty());
    let deps = serde_yaml::from_value::<Vec<YDep>>(spec.dependencies)
        .unwrap_or_default()
        .into_iter()
        .map(|d| {
            let requirements = d.requirement.render();
            let dep_type = d
                .dep_type
                .unwrap_or_default()
                .trim_start_matches(':')
                .to_string();
            GemDependency {
                name: d.name,
                requirements: if requirements.is_empty() {
                    ">= 0".to_string()
                } else {
                    requirements
                },
                dep_type,
            }
        })
        .collect::<Vec<_>>();
    if !deps.is_empty() {
        gemspec.dependencies = Some(deps);
    }
}

/// OS tokens that `Gem::Platform#to_s` follows with an OS version
/// (`x86_64-darwin-19`, `x86-mswin32-60`). A digit-leading segment right after
/// one of these is part of the platform, not the gem version.
const VERSIONED_PLATFORM_OS: &[&str] = &[
    "darwin",
    "freebsd",
    "openbsd",
    "netbsdelf",
    "solaris",
    "aix",
    "mswin32",
    "mswin64",
];

/// Index of the segment where the version starts in a `-`-split
/// `<name>-<version>[-<platform>]` basename, or `None` when no segment after
/// the first is digit-leading.
///
/// `Gem::Package` names a gem file `#{name}-#{version}[-#{platform}]` and the
/// name may itself contain hyphen-digit segments, so the version starts at the
/// LAST hyphen followed by a digit-leading segment (#4645): `qa-gem-2-1.0.0`
/// splits as `qa-gem-2` / `1.0.0`. Two guards keep the platform out of the
/// version: candidates stop at the first dotted digit-leading segment (a
/// `1.15.4` is a version, never part of a name), and a digit-leading segment
/// right after a versioned OS token (`darwin-19`) is skipped.
fn gem_version_start(parts: &[&str]) -> Option<usize> {
    let digit_leading = |p: &str| p.starts_with(|c: char| c.is_ascii_digit());
    let mut best = None;
    for (i, part) in parts.iter().enumerate().skip(1) {
        if !digit_leading(part) {
            continue;
        }
        let after_os = VERSIONED_PLATFORM_OS
            .iter()
            .any(|os| parts[i - 1].eq_ignore_ascii_case(os));
        if best.is_none() || !after_os {
            best = Some(i);
        }
        if part.contains('.') {
            break;
        }
    }
    best
}

/// Parse the gem name out of a `<name>-<version>[-<platform>].gem` filename.
///
/// Returns `None` if the filename does not parse as a gem (no `.gem`
/// extension, no version separator, or the resulting name fails
/// [`is_valid_rubygems_name`]). The case-insensitive `.gem` extension match
/// is load-bearing for the shadowing guard. Without it, an attacker
/// requesting `rails-7.0.gem` vs `rails-7.0.GEM` could bypass the guard.
///
/// Cross-format shadowing guard primitive (#1217 follow-up, ak-hv3s).
/// Mirrors the hex parser shape: parse with fail-closed semantics, then
/// hand the result to [`crate::api::handlers::proxy_helpers::
/// virtual_non_remote_owns_name`].
pub(crate) fn package_name_from_gem_filename(filename: &str) -> Option<String> {
    let lowered = filename.to_ascii_lowercase();
    let without_ext = lowered.strip_suffix(".gem")?;
    let parts: Vec<&str> = without_ext.split('-').collect();
    let candidate = parts[..gem_version_start(&parts)?].join("-");
    is_valid_rubygems_name(&candidate).then_some(candidate)
}

/// Split a stored gem filename (`<name>-<version>(-<platform>)?.gem`) into the
/// `(name, version)` a spec-index client reconstructs the download filename
/// from. Returns `None` when the basename does not follow the gem naming
/// convention (an arbitrary bare-path object), so callers can fall back to the
/// stored coordinate columns.
///
/// The spec indices carry `[name, version, platform]` and `gem install`
/// reconstructs `{name}-{version}.gem`, which the download route resolves by
/// filename suffix. Native pushes store `{name}/{version}/{name}-{version}.gem`,
/// whose basename parses back to the same coordinates (byte-identical); a
/// generic bare-path upload stores the whole basename as `name` and a
/// `sha256-<prefix>` fallback `version`, so re-deriving from the filename keeps
/// the advertised coordinate coherent with what the route can serve.
pub(crate) fn coordinates_from_gem_filename(filename: &str) -> Option<(String, String)> {
    RubygemsHandler::parse_gem_filename(filename)
        .ok()
        .map(|(name, version, _platform)| (name, version))
}

/// Validate a gem name. RubyGems names match `[A-Za-z0-9._-]+` and may
/// not start with `.` or `-`. The shadowing guard lowercases via Postgres
/// `LOWER()`, so we restrict to ASCII to avoid homoglyph attacks where
/// SQL `LOWER()` and Rust `to_ascii_lowercase` disagree.
///
/// We deliberately reject the dot character even though it is permitted
/// by the spec: real gem names in the top-million almost never contain
/// dots and accepting them would let `..` slip through the path-traversal
/// gate. Operators publishing dot-named gems will hit the validator on
/// download; they can upload, just not benefit from the shadowing guard
/// on the dot-name. The fail-closed default returns `None` (no guard
/// fires) for dot-named filenames so behavior matches pre-#1217.
pub(crate) fn is_valid_rubygems_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

impl Default for RubygemsHandler {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl FormatHandler for RubygemsHandler {
    fn format(&self) -> RepositoryFormat {
        RepositoryFormat::Rubygems
    }

    async fn parse_metadata(&self, path: &str, content: &Bytes) -> Result<serde_json::Value> {
        let info = Self::parse_path(path)?;

        let mut metadata = serde_json::json!({
            "operation": format!("{:?}", info.operation),
        });

        if let Some(name) = &info.name {
            metadata["name"] = serde_json::Value::String(name.clone());
        }

        if let Some(version) = &info.version {
            metadata["version"] = serde_json::Value::String(version.clone());
        }

        if let Some(platform) = &info.platform {
            metadata["platform"] = serde_json::Value::String(platform.clone());
        }

        // Extract gemspec if this is a gem file
        if !content.is_empty() && matches!(info.operation, RubygemsOperation::Gem) {
            // #2561: permit-scoped decode; on saturation it waits briefly for a
            // slot (#6230), and skips this best-effort enrichment if none frees.
            if let Ok(Ok(gemspec)) =
                crate::util::bounded_archive::with_ingest_extraction_waiting(|| {
                    Self::extract_gemspec(content)
                })
                .await
            {
                // #4645: the gemspec is authoritative for coordinates; the
                // filename split is only a fallback when it cannot be read.
                metadata["name"] = serde_json::Value::String(gemspec.name.clone());
                metadata["version"] = serde_json::Value::String(gemspec.version.clone());
                metadata["gemspec"] = serde_json::to_value(&gemspec)?;
            }
        }

        Ok(metadata)
    }

    async fn validate(&self, path: &str, content: &Bytes) -> Result<()> {
        let info = Self::parse_path(path)?;

        // Validate gem packages
        if !content.is_empty() && matches!(info.operation, RubygemsOperation::Gem) {
            // #2561: permit-scoped decode; on saturation it waits briefly
            // for a slot, then sheds 503 (#6230).
            let gemspec = crate::util::bounded_archive::with_ingest_extraction_waiting(|| {
                Self::extract_gemspec(content)
            })
            .await??;

            // Verify name matches
            if let Some(path_name) = &info.name {
                if &gemspec.name != path_name {
                    return Err(AppError::Validation(format!(
                        "Gem name mismatch: path says '{}' but gemspec says '{}'",
                        path_name, gemspec.name
                    )));
                }
            }

            // Verify version matches
            if let Some(path_version) = &info.version {
                if &gemspec.version != path_version {
                    return Err(AppError::Validation(format!(
                        "Version mismatch: path says '{}' but gemspec says '{}'",
                        path_version, gemspec.version
                    )));
                }
            }
        }

        Ok(())
    }

    async fn generate_index(&self) -> Result<Option<Vec<(String, Bytes)>>> {
        // Indices are generated on demand
        Ok(None)
    }
}

/// RubyGems path info
#[derive(Debug)]
pub struct RubygemsPathInfo {
    pub name: Option<String>,
    pub version: Option<String>,
    pub platform: Option<String>,
    pub operation: RubygemsOperation,
}

/// RubyGems operation type
#[derive(Debug)]
pub enum RubygemsOperation {
    Gem,
    QuickIndex,
    Specs,
    LatestSpecs,
    PrereleaseSpecs,
    GemInfo,
    Versions,
    Dependencies,
}

/// Gemspec structure
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct GemSpec {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub authors: Option<Vec<String>>,
    /// Stored under a key of its own: servers up to 1.13.10 read `email` as a
    /// single string and serve a gemspec without dependencies when that fails.
    #[serde(default, rename = "emails", alias = "email")]
    pub email: Option<GemEmail>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub homepage: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub licenses: Option<Vec<String>>,
    #[serde(default)]
    pub required_ruby_version: Option<String>,
    #[serde(default)]
    pub dependencies: Option<Vec<GemDependency>>,
}

/// RubyGems accepts either a single contact address or an array of addresses.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum GemEmail {
    Single(String),
    Multiple(Vec<String>),
}

/// Gem dependency
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GemDependency {
    pub name: String,
    pub requirements: String,
    #[serde(default)]
    pub dep_type: String,
}

/// Gem info (JSON API response)
#[derive(Debug, Serialize, Deserialize)]
pub struct GemInfo {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub authors: String,
    #[serde(default)]
    pub info: String,
    #[serde(default)]
    pub licenses: Vec<String>,
    #[serde(default)]
    pub homepage_uri: Option<String>,
    #[serde(default)]
    pub source_code_uri: Option<String>,
    #[serde(default)]
    pub documentation_uri: Option<String>,
    pub downloads: u64,
    pub version_downloads: u64,
    #[serde(default)]
    pub sha: Option<String>,
    #[serde(default)]
    pub dependencies: GemDependencies,
}

/// Gem dependencies by type
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct GemDependencies {
    #[serde(default)]
    pub runtime: Vec<DependencyInfo>,
    #[serde(default)]
    pub development: Vec<DependencyInfo>,
}

/// Dependency info
#[derive(Debug, Serialize, Deserialize)]
pub struct DependencyInfo {
    pub name: String,
    pub requirements: String,
}

/// Specs entry (for specs.4.8 index)
#[derive(Debug, Serialize, Deserialize)]
pub struct SpecsEntry {
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub platform: String,
}

fn declared_licenses(spec: &GemSpec) -> &[String] {
    spec.licenses
        .as_deref()
        .or_else(|| spec.license.as_ref().map(std::slice::from_ref))
        .unwrap_or_default()
}

/// Generate gem info JSON
pub fn generate_gem_info(gemspec: &GemSpec, sha256: &str, downloads: u64) -> GemInfo {
    GemInfo {
        name: gemspec.name.clone(),
        version: gemspec.version.clone(),
        platform: gemspec.platform.clone(),
        authors: gemspec
            .authors
            .as_ref()
            .map(|a| a.join(", "))
            .unwrap_or_default(),
        info: gemspec.description.clone().unwrap_or_default(),
        licenses: declared_licenses(gemspec).to_vec(),
        homepage_uri: gemspec.homepage.clone(),
        source_code_uri: None,
        documentation_uri: None,
        downloads,
        version_downloads: downloads,
        sha: Some(sha256.to_string()),
        dependencies: GemDependencies::default(),
    }
}

// ---------------------------------------------------------------------------
// Ruby Marshal 4.8 encoding for the legacy specs index
// ---------------------------------------------------------------------------
//
// The RubyGems legacy index protocol (`specs.4.8.gz`, `latest_specs.4.8.gz`,
// `prerelease_specs.4.8.gz`) requires the gzip payload to be a Ruby
// `Marshal.dump` of an `Array` of `[name(String), Gem::Version, platform(String)]`
// triples — NOT JSON. A real `gem`/`bundler` client parses the index with
// `Gem::SafeMarshal` and aborts on anything whose first two bytes are not the
// Marshal 4.8 magic `\x04\x08`.
//
// This is a minimal encoder for exactly that structure, byte-compatible with
// what `Marshal.dump` produces on Ruby 3.x (verified against a real
// ruby-generated stream). It intentionally supports only the node kinds the
// specs index uses:
//   * `[` array            (TYPE_ARRAY, 0x5b)
//   * `I"` UTF-8 string     (instance-var wrapper + TYPE_STRING with `:E => true`)
//   * `U` user-marshal obj  (TYPE_USRMARSHAL, 0x55) for `Gem::Version`
//   * `:`/`;` symbols        (TYPE_SYMBOL / TYPE_SYMLINK with a shared symbol table)
//
// `Gem::Version` marshals as a user-object (`marshal_dump` returns `[@version]`),
// so on the wire it is `U <:Gem::Version> [ <version-string> ]`.

/// Incremental Ruby Marshal 4.8 writer with a symbol table (for symlinks).
struct MarshalWriter {
    out: Vec<u8>,
    symbols: Vec<String>,
}

impl MarshalWriter {
    fn new() -> Self {
        // Marshal 4.8 magic header.
        Self {
            out: vec![0x04, 0x08],
            symbols: Vec::new(),
        }
    }

    /// Marshal variable-length signed integer (`w_long` in Ruby's marshal.c).
    fn write_long(&mut self, n: i64) {
        if n == 0 {
            self.out.push(0);
            return;
        }
        if (1..123).contains(&n) {
            self.out.push((n + 5) as u8);
            return;
        }
        if (-123..0).contains(&n) {
            self.out.push((n - 5) as u8);
            return;
        }
        let mut buf = [0u8; 9];
        let mut x = n;
        let mut i = 1usize;
        loop {
            buf[i] = (x & 0xff) as u8;
            x >>= 8;
            if x == 0 {
                buf[0] = i as u8;
                break;
            }
            if x == -1 {
                buf[0] = (i as i8).wrapping_neg() as u8;
                break;
            }
            i += 1;
            if i >= buf.len() {
                buf[0] = (i - 1) as u8;
                break;
            }
        }
        let count = (buf[0] as i8).unsigned_abs() as usize;
        self.out.push(buf[0]);
        self.out.extend_from_slice(&buf[1..=count]);
    }

    /// A symbol: emit the bytes on first use, a symlink to the table on reuse.
    fn write_symbol(&mut self, sym: &str) {
        if let Some(idx) = self.symbols.iter().position(|s| s == sym) {
            self.out.push(b';'); // TYPE_SYMLINK
            self.write_long(idx as i64);
        } else {
            self.out.push(b':'); // TYPE_SYMBOL
            self.write_long(sym.len() as i64);
            self.out.extend_from_slice(sym.as_bytes());
            self.symbols.push(sym.to_string());
        }
    }

    /// A UTF-8 String, wrapped in the `I` instance-var envelope carrying the
    /// single `:E => true` encoding ivar (exactly how Ruby dumps a UTF-8 string).
    fn write_utf8_string(&mut self, s: &str) {
        self.out.push(b'I'); // TYPE_IVAR
        self.out.push(b'"'); // TYPE_STRING
        self.write_long(s.len() as i64);
        self.out.extend_from_slice(s.as_bytes());
        self.write_long(1); // one instance variable
        self.write_symbol("E");
        self.out.push(b'T'); // true == UTF-8
    }

    /// A `Gem::Version` user-marshal object whose `marshal_dump` is `[version]`.
    fn write_gem_version(&mut self, version: &str) {
        self.out.push(b'U'); // TYPE_USRMARSHAL
        self.write_symbol("Gem::Version");
        self.out.push(b'['); // marshal_dump array
        self.write_long(1);
        self.write_utf8_string(version);
    }

    fn write_nil(&mut self) {
        self.out.push(b'0'); // TYPE_NIL
    }

    fn write_bool(&mut self, b: bool) {
        self.out.push(if b { b'T' } else { b'F' });
    }

    fn write_fixnum(&mut self, n: i64) {
        self.out.push(b'i'); // TYPE_FIXNUM
        self.write_long(n);
    }

    fn write_array_header(&mut self, len: usize) {
        self.out.push(b'['); // TYPE_ARRAY
        self.write_long(len as i64);
    }

    /// Empty hash `{}`.
    fn write_empty_hash(&mut self) {
        self.out.push(b'{'); // TYPE_HASH
        self.write_long(0);
    }

    /// A `Gem::Requirement` user-marshal object. `marshal_dump` is
    /// `[[[op, Gem::Version], ...]]` (an array wrapping the constraint list).
    fn write_gem_requirement(&mut self, constraints: &[(String, String)]) {
        self.out.push(b'U'); // TYPE_USRMARSHAL
        self.write_symbol("Gem::Requirement");
        self.write_array_header(1); // marshal_dump wrapper
        self.write_array_header(constraints.len()); // @requirements
        for (op, ver) in constraints {
            self.write_array_header(2);
            self.write_utf8_string(op);
            self.write_gem_version(ver);
        }
    }

    /// A `Gem::Dependency` regular object (`o`) with its permitted ivars. We
    /// emit `@version_requirements` as a second, equal `Gem::Requirement` rather
    /// than a Marshal object-link (both are valid; the client only reads the
    /// value). `dev` selects the `:development` vs `:runtime` type symbol.
    fn write_gem_dependency(&mut self, name: &str, constraints: &[(String, String)], dev: bool) {
        self.out.push(b'o'); // TYPE_OBJECT
        self.write_symbol("Gem::Dependency");
        self.write_long(5); // ivar count
        self.write_symbol("@name");
        self.write_utf8_string(name);
        self.write_symbol("@requirement");
        self.write_gem_requirement(constraints);
        self.write_symbol("@type");
        self.write_symbol(if dev { "development" } else { "runtime" });
        self.write_symbol("@prerelease");
        self.write_bool(false);
        self.write_symbol("@version_requirements");
        self.write_gem_requirement(constraints);
    }
}

/// Parse a RubyGems requirement string (e.g. `">= 1.0, < 2.0"`, `"= 2.0.0"`,
/// `"1.2.3"`) into `(operator, version)` constraint pairs. An empty/absent
/// requirement becomes the unrestricted `">= 0"`.
fn parse_requirement_constraints(req: &str) -> Vec<(String, String)> {
    let constraints: Vec<(String, String)> = req
        .split(',')
        .filter_map(|part| {
            let p = part.trim();
            if p.is_empty() {
                return None;
            }
            // Longest operators first so `>=`/`<=`/`!=`/`~>` win over `>`/`<`/`=`.
            for op in ["<=", ">=", "!=", "~>", "=", "<", ">"] {
                if let Some(rest) = p.strip_prefix(op) {
                    return Some((op.to_string(), rest.trim().to_string()));
                }
            }
            // Bare version means an exact match.
            Some(("=".to_string(), p.to_string()))
        })
        .collect();
    if constraints.is_empty() {
        vec![(">=".to_string(), "0".to_string())]
    } else {
        constraints
    }
}

/// Marshal-encode the quick "gemspec" served at
/// `quick/Marshal.4.8/<full_name>.gemspec.rz`. RubyGems fetches this to resolve
/// a gem's dependencies during `gem install`; it is `Marshal.dump(spec)` where
/// `Gem::Specification#_dump` emits a `Gem::Specification` user-defined object
/// wrapping a 19-element field array. The returned bytes are the raw Marshal
/// 4.8 stream (the caller applies the `.rz` zlib wrapper).
pub fn marshal_quick_spec(spec: &GemSpec) -> Vec<u8> {
    let platform = spec.platform.as_deref().unwrap_or("ruby");
    let summary = spec.summary.as_deref().unwrap_or("");
    let authors = spec.authors.as_deref().unwrap_or_default();
    let licenses = declared_licenses(spec);
    let ge0 = vec![(">=".to_string(), "0".to_string())];
    let required_ruby = spec
        .required_ruby_version
        .as_deref()
        .map(parse_requirement_constraints)
        .unwrap_or_else(|| ge0.clone());

    // Build the inner 19-element field array exactly in `_dump` order.
    let mut inner = MarshalWriter::new();
    inner.write_array_header(19);
    inner.write_utf8_string("3.0.0"); // 0: rubygems_version (compat only)
    inner.write_fixnum(4); // 1: specification_version
    inner.write_utf8_string(&spec.name); // 2: name
    inner.write_gem_version(&spec.version); // 3: version
    inner.write_nil(); // 4: date -> client defaults to TODAY
    inner.write_utf8_string(summary); // 5: summary
    inner.write_gem_requirement(&required_ruby); // 6: required_ruby_version
    inner.write_gem_requirement(&ge0); // 7: required_rubygems_version
    inner.write_utf8_string(platform); // 8: original_platform (used by _load)
                                       // 9: dependencies
    let deps = spec.dependencies.clone().unwrap_or_default();
    inner.write_array_header(deps.len());
    for dep in &deps {
        let constraints = parse_requirement_constraints(&dep.requirements);
        let dev = dep.dep_type.eq_ignore_ascii_case("development");
        inner.write_gem_dependency(&dep.name, &constraints, dev);
    }
    inner.write_utf8_string(""); // 10: rubyforge_project placeholder
    match &spec.email {
        Some(GemEmail::Single(email)) => inner.write_utf8_string(email),
        Some(GemEmail::Multiple(emails)) => {
            inner.write_array_header(emails.len());
            for email in emails {
                inner.write_utf8_string(email);
            }
        }
        None => inner.write_nil(),
    } // 11: email
      // 12: authors
    inner.write_array_header(authors.len());
    for a in authors {
        inner.write_utf8_string(a);
    }
    inner.write_nil(); // 13: description
    inner.write_nil(); // 14: homepage
    inner.write_bool(true); // 15: has_rdoc
    inner.write_utf8_string(platform); // 16: new_platform / platform
    inner.write_array_header(licenses.len()); // 17: licenses
    for license in licenses {
        inner.write_utf8_string(license);
    }
    inner.write_empty_hash(); // 18: metadata
    let inner_bytes = inner.out;

    // Wrap as a `Gem::Specification` user-defined (`_dump`) object.
    let mut outer = MarshalWriter::new();
    outer.out.push(b'u'); // TYPE_USERDEF
    outer.write_symbol("Gem::Specification");
    outer.write_long(inner_bytes.len() as i64); // byte-string length prefix
    outer.out.extend_from_slice(&inner_bytes);
    outer.out
}

/// Marshal-encode a RubyGems specs index: an array of
/// `[name, Gem::Version(version), platform]` triples. The returned bytes are a
/// Ruby Marshal 4.8 stream (leading `\x04\x08`), ready to be gzipped and served
/// as `specs.4.8.gz` / `latest_specs.4.8.gz` / `prerelease_specs.4.8.gz`.
pub fn marshal_specs_index<S: AsRef<str>>(specs: &[(S, S, S)]) -> Vec<u8> {
    let mut w = MarshalWriter::new();
    w.out.push(b'['); // outer array
    w.write_long(specs.len() as i64);
    for (name, version, platform) in specs {
        w.out.push(b'['); // triple
        w.write_long(3);
        w.write_utf8_string(name.as_ref());
        w.write_gem_version(version.as_ref());
        w.write_utf8_string(platform.as_ref());
    }
    w.out
}

// ---------------------------------------------------------------------------
// Ruby Marshal 4.8 decoding for an upstream specs index (#4280)
// ---------------------------------------------------------------------------
//
// A virtual repository that mixes hosted and remote members has to merge the
// upstream `specs.4.8.gz` with its hosted gems, so it has to read the upstream
// Marshal stream. rubygems.org generates that stream with `Marshal.dump`, which
// emits `@` object links for repeated objects: the shared `"ruby"` platform
// String and the interned `Gem::Version` instances (`Gem::Version.new` caches
// by version string). The reader therefore keeps Ruby's object table in the
// same order `r_entry` fills it. Arrays, hashes and user-marshal objects take
// their slot BEFORE their children are read; strings, floats and bignums take
// it after.

/// One `(name, version, platform)` entry of a specs index. `Arc<str>` lets an
/// `@` object link (the shared `"ruby"` platform, an interned `Gem::Version`)
/// reuse the first allocation instead of copying the string per entry.
pub type SpecEntry = (Arc<str>, Arc<str>, Arc<str>);

/// Nesting limit for the Marshal reader. A specs index nests four levels
/// (outer array, triple, `Gem::Version`, its dump array); anything much deeper
/// is not a specs index and must not recurse unbounded.
const MARSHAL_MAX_DEPTH: usize = 32;

/// A decoded Marshal value, limited to what a specs index can contain.
#[derive(Debug, Clone)]
enum MarshalValue {
    Str(Arc<str>),
    Version(Arc<str>),
    Array(Vec<MarshalValue>),
    /// Anything else (nil, booleans, integers, symbols, hashes, floats,
    /// non-`Gem::Version` user objects). Valid Marshal, but never a field the
    /// specs index needs.
    Other,
}

/// An object-table slot. Only strings and versions are ever the target of a
/// link a specs index needs; other slots keep their position so later link
/// indices stay aligned with Ruby's numbering.
#[derive(Clone)]
enum MarshalObject {
    Str(Arc<str>),
    Version(Arc<str>),
    Opaque,
}

struct MarshalReader<'a> {
    data: &'a [u8],
    pos: usize,
    symbols: Vec<Arc<str>>,
    objects: Vec<MarshalObject>,
}

impl<'a> MarshalReader<'a> {
    fn new(data: &'a [u8]) -> std::result::Result<Self, String> {
        if data.len() < 2 || data[0] != 0x04 || data[1] != 0x08 {
            return Err("not a Ruby Marshal 4.8 stream".to_string());
        }
        Ok(Self {
            data,
            pos: 2,
            symbols: Vec::new(),
            objects: Vec::new(),
        })
    }

    fn byte(&mut self) -> std::result::Result<u8, String> {
        let b = *self
            .data
            .get(self.pos)
            .ok_or_else(|| format!("truncated Marshal stream at byte {}", self.pos))?;
        self.pos += 1;
        Ok(b)
    }

    fn bytes(&mut self, len: usize) -> std::result::Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(len)
            .filter(|end| *end <= self.data.len())
            .ok_or_else(|| format!("truncated Marshal stream at byte {}", self.pos))?;
        let out = &self.data[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    /// Marshal variable-length signed integer (`r_long` in Ruby's marshal.c).
    fn long(&mut self) -> std::result::Result<i64, String> {
        let c = self.byte()? as i8;
        match c {
            0 => Ok(0),
            5..=127 => Ok(i64::from(c) - 5),
            -128..=-5 => Ok(i64::from(c) + 5),
            1..=4 => {
                let mut x: i64 = 0;
                for i in 0..c as u32 {
                    x |= i64::from(self.byte()?) << (8 * i);
                }
                Ok(x)
            }
            _ => {
                // -4..=-1: a negative number in `-c` little-endian bytes.
                let mut x: i64 = -1;
                for i in 0..u32::from(c.unsigned_abs()) {
                    x &= !(0xff << (8 * i));
                    x |= i64::from(self.byte()?) << (8 * i);
                }
                Ok(x)
            }
        }
    }

    /// A non-negative length or index, bounded by the bytes left so a hostile
    /// count cannot drive a huge allocation.
    fn count(&mut self) -> std::result::Result<usize, String> {
        let n = self.long()?;
        usize::try_from(n)
            .ok()
            .filter(|n| *n <= self.data.len())
            .ok_or_else(|| format!("invalid Marshal length {n} at byte {}", self.pos))
    }

    fn raw_string(&mut self) -> std::result::Result<Arc<str>, String> {
        let len = self.count()?;
        let raw = self.bytes(len)?;
        Ok(Arc::from(String::from_utf8_lossy(raw).as_ref()))
    }

    fn symbol(&mut self) -> std::result::Result<Arc<str>, String> {
        match self.byte()? {
            b':' => {
                let sym = self.raw_string()?;
                self.symbols.push(sym.clone());
                Ok(sym)
            }
            b';' => {
                let idx = self.count()?;
                self.symbols
                    .get(idx)
                    .cloned()
                    .ok_or_else(|| format!("dangling Marshal symlink {idx}"))
            }
            t => Err(format!(
                "expected a Marshal symbol, found type 0x{t:02x} at byte {}",
                self.pos - 1
            )),
        }
    }

    fn reserve_slot(&mut self) -> usize {
        self.objects.push(MarshalObject::Opaque);
        self.objects.len() - 1
    }

    fn value(&mut self, depth: usize) -> std::result::Result<MarshalValue, String> {
        if depth > MARSHAL_MAX_DEPTH {
            return Err("Marshal stream nests too deeply for a specs index".to_string());
        }
        let at = self.pos;
        match self.byte()? {
            b'0' | b'T' | b'F' => Ok(MarshalValue::Other),
            b'i' => {
                self.long()?;
                Ok(MarshalValue::Other)
            }
            b':' | b';' => {
                self.pos -= 1;
                self.symbol()?;
                Ok(MarshalValue::Other)
            }
            b'"' => {
                let s = self.raw_string()?;
                self.objects.push(MarshalObject::Str(s.clone()));
                Ok(MarshalValue::Str(s))
            }
            b'f' => {
                self.raw_string()?;
                self.objects.push(MarshalObject::Opaque);
                Ok(MarshalValue::Other)
            }
            b'l' => {
                self.byte()?; // sign
                let shorts = self.count()?;
                self.bytes(shorts.saturating_mul(2))?;
                self.objects.push(MarshalObject::Opaque);
                Ok(MarshalValue::Other)
            }
            b'I' => {
                // Instance-variable envelope (a String's encoding): the wrapped
                // object, then `count` symbol/value pairs that do not matter here.
                let inner = self.value(depth + 1)?;
                let ivars = self.count()?;
                for _ in 0..ivars {
                    self.symbol()?;
                    self.value(depth + 1)?;
                }
                Ok(inner)
            }
            b'[' => {
                self.reserve_slot();
                let len = self.count()?;
                let mut items = Vec::with_capacity(len.min(64));
                for _ in 0..len {
                    items.push(self.value(depth + 1)?);
                }
                Ok(MarshalValue::Array(items))
            }
            b'{' => {
                self.reserve_slot();
                let pairs = self.count()?;
                for _ in 0..pairs {
                    self.value(depth + 1)?;
                    self.value(depth + 1)?;
                }
                Ok(MarshalValue::Other)
            }
            b'U' => {
                let slot = self.reserve_slot();
                let class = self.symbol()?;
                let dumped = self.value(depth + 1)?;
                if &*class == "Gem::Version" {
                    if let MarshalValue::Array(items) = &dumped {
                        if let Some(MarshalValue::Str(v)) = items.first() {
                            self.objects[slot] = MarshalObject::Version(v.clone());
                            return Ok(MarshalValue::Version(v.clone()));
                        }
                    }
                    return Err(format!("malformed Gem::Version at byte {at}"));
                }
                Ok(MarshalValue::Other)
            }
            b'@' => {
                let idx = self.count()?;
                match self.objects.get(idx) {
                    Some(MarshalObject::Str(s)) => Ok(MarshalValue::Str(s.clone())),
                    Some(MarshalObject::Version(v)) => Ok(MarshalValue::Version(v.clone())),
                    Some(MarshalObject::Opaque) => Ok(MarshalValue::Other),
                    None => Err(format!("dangling Marshal object link {idx} at byte {at}")),
                }
            }
            t => Err(format!(
                "unsupported Marshal type 0x{t:02x} at byte {at} in a specs index"
            )),
        }
    }
}

/// Decode a RubyGems specs index (`Marshal.dump` of
/// `[[name, Gem::Version, platform], ...]`, NOT gzipped) into its entries.
///
/// Fails on anything that is not that shape rather than returning a partial
/// list: a virtual repository that silently merged half an upstream index
/// would tell clients the missing gems do not exist (#4192).
pub fn unmarshal_specs_index(data: &[u8]) -> std::result::Result<Vec<SpecEntry>, String> {
    let mut r = MarshalReader::new(data)?;
    if r.byte()? != b'[' {
        return Err("specs index is not a Marshal Array".to_string());
    }
    r.reserve_slot();
    let len = r.count()?;
    let mut out = Vec::with_capacity(len.min(1 << 20));
    for i in 0..len {
        let MarshalValue::Array(fields) = r.value(1)? else {
            return Err(format!("specs index entry {i} is not an Array"));
        };
        let (name, version, platform) = match fields.as_slice() {
            [MarshalValue::Str(n), MarshalValue::Version(v) | MarshalValue::Str(v), MarshalValue::Str(p)] => {
                (n.clone(), v.clone(), p.clone())
            }
            _ => {
                return Err(format!(
                    "specs index entry {i} is not a [name, version, platform] triple"
                ))
            }
        };
        out.push((name, version, platform));
    }
    if r.pos != data.len() {
        return Err(format!(
            "{} trailing bytes after the specs index",
            data.len() - r.pos
        ));
    }
    Ok(out)
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod marshal_tests {
    use super::*;

    // Golden bytes captured from a real Ruby 3.x `Marshal.dump` of the exact
    // structure the specs index uses:
    //   Marshal.dump([["dtf-marker", Gem::Version.new("1.0.0"), "ruby"]])
    #[test]
    fn test_marshal_specs_golden_single() {
        let specs = vec![(
            "dtf-marker".to_string(),
            "1.0.0".to_string(),
            "ruby".to_string(),
        )];
        let got = marshal_specs_index(&specs);
        let want: &[u8] = &[
            0x04, 0x08, 0x5b, 0x06, 0x5b, 0x08, 0x49, 0x22, 0x0f, 0x64, 0x74, 0x66, 0x2d, 0x6d,
            0x61, 0x72, 0x6b, 0x65, 0x72, 0x06, 0x3a, 0x06, 0x45, 0x54, 0x55, 0x3a, 0x11, 0x47,
            0x65, 0x6d, 0x3a, 0x3a, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x5b, 0x06, 0x49,
            0x22, 0x0a, 0x31, 0x2e, 0x30, 0x2e, 0x30, 0x06, 0x3b, 0x00, 0x54, 0x49, 0x22, 0x09,
            0x72, 0x75, 0x62, 0x79, 0x06, 0x3b, 0x00, 0x54,
        ];
        assert_eq!(got, want, "single-entry specs marshal must be byte-exact");
    }

    // Marshal.dump([["dtf-marker", Gem::Version.new("1.0.0"), "ruby"],
    //               ["other-gem",  Gem::Version.new("2.1.3"), "java"]])
    // Exercises symbol-table reuse (`;` symlinks for :E and :Gem::Version).
    #[test]
    fn test_marshal_specs_golden_two_entries_symlinks() {
        let specs = vec![
            (
                "dtf-marker".to_string(),
                "1.0.0".to_string(),
                "ruby".to_string(),
            ),
            (
                "other-gem".to_string(),
                "2.1.3".to_string(),
                "java".to_string(),
            ),
        ];
        let got = marshal_specs_index(&specs);
        let want: &[u8] = &[
            0x04, 0x08, 0x5b, 0x07, 0x5b, 0x08, 0x49, 0x22, 0x0f, 0x64, 0x74, 0x66, 0x2d, 0x6d,
            0x61, 0x72, 0x6b, 0x65, 0x72, 0x06, 0x3a, 0x06, 0x45, 0x54, 0x55, 0x3a, 0x11, 0x47,
            0x65, 0x6d, 0x3a, 0x3a, 0x56, 0x65, 0x72, 0x73, 0x69, 0x6f, 0x6e, 0x5b, 0x06, 0x49,
            0x22, 0x0a, 0x31, 0x2e, 0x30, 0x2e, 0x30, 0x06, 0x3b, 0x00, 0x54, 0x49, 0x22, 0x09,
            0x72, 0x75, 0x62, 0x79, 0x06, 0x3b, 0x00, 0x54, 0x5b, 0x08, 0x49, 0x22, 0x0e, 0x6f,
            0x74, 0x68, 0x65, 0x72, 0x2d, 0x67, 0x65, 0x6d, 0x06, 0x3b, 0x00, 0x54, 0x55, 0x3b,
            0x06, 0x5b, 0x06, 0x49, 0x22, 0x0a, 0x32, 0x2e, 0x31, 0x2e, 0x33, 0x06, 0x3b, 0x00,
            0x54, 0x49, 0x22, 0x09, 0x6a, 0x61, 0x76, 0x61, 0x06, 0x3b, 0x00, 0x54,
        ];
        assert_eq!(got, want, "two-entry specs marshal must be byte-exact");
    }

    // Marshal.dump([]) == "\x04\x08[\x00"
    #[test]
    fn test_marshal_specs_empty() {
        let got = marshal_specs_index::<String>(&[]);
        assert_eq!(got, vec![0x04, 0x08, 0x5b, 0x00]);
    }

    #[test]
    fn test_marshal_magic_header() {
        let specs = vec![("a".to_string(), "1".to_string(), "ruby".to_string())];
        let got = marshal_specs_index(&specs);
        // Marshal 4.8 magic — this is precisely the byte the client checks
        // (the JSON regression produced 0x5b 0x5b == "[[").
        assert_eq!(&got[0..2], &[0x04, 0x08]);
    }

    // Multi-byte length encoding (array length > 122) must match Ruby's w_long.
    #[test]
    fn test_marshal_large_array_length_bytes() {
        let specs: Vec<(String, String, String)> = (0..130)
            .map(|i| (format!("g{i}"), "1.0.0".to_string(), "ruby".to_string()))
            .collect();
        let got = marshal_specs_index(&specs);
        // 04 08 5b <01 82> ...  (130 == 0x82 in one continuation byte)
        assert_eq!(&got[0..5], &[0x04, 0x08, 0x5b, 0x01, 0x82]);
    }

    // The quick gemspec is `Marshal.dump(spec)`, i.e. a `Gem::Specification`
    // user-defined object (`u`) wrapping a nested Marshal field array. The exact
    // wire shape was validated end-to-end against real `Marshal.load` in Ruby.
    #[test]
    fn test_marshal_quick_spec_shape() {
        let spec = GemSpec {
            name: "dtf-marker".into(),
            version: "1.0.0".into(),
            platform: None,
            summary: Some("marker".into()),
            authors: Some(vec!["dtf".into()]),
            ..Default::default()
        };
        let got = marshal_quick_spec(&spec);
        // Marshal 4.8 magic + TYPE_USERDEF ('u').
        assert_eq!(&got[0..3], &[0x04, 0x08, b'u']);
        // The class symbol follows: `:` len(18) "Gem::Specification".
        assert_eq!(got[3], b':');
        assert_eq!(&got[5..5 + 18], b"Gem::Specification");
        // The user-defined payload is itself a Marshal 4.8 array stream.
        let idx = got
            .windows(4)
            .position(|w| w == [0x04, 0x08, b'[', 0x18])
            .expect("inner field array (19 elements) present");
        assert!(idx > 20);
    }

    #[test]
    fn test_parse_requirement_constraints() {
        assert_eq!(
            parse_requirement_constraints("= 2.0.0"),
            vec![("=".to_string(), "2.0.0".to_string())]
        );
        assert_eq!(
            parse_requirement_constraints(">= 1.0, < 2.0"),
            vec![
                (">=".to_string(), "1.0".to_string()),
                ("<".to_string(), "2.0".to_string())
            ]
        );
        // Bare version defaults to exact match; empty defaults to ">= 0".
        assert_eq!(
            parse_requirement_constraints("3.1.4"),
            vec![("=".to_string(), "3.1.4".to_string())]
        );
        assert_eq!(
            parse_requirement_constraints(""),
            vec![(">=".to_string(), "0".to_string())]
        );
    }

    #[test]
    fn test_parse_gemspec_dependencies() {
        // Minimal slice of a real `gem build` metadata.gz YAML, incl. Ruby tags.
        let yaml = r#"--- !ruby/object:Gem::Specification
name: dtf-app
version: !ruby/object:Gem::Version
  version: 1.0.0
dependencies:
- !ruby/object:Gem::Dependency
  name: dtf-dep
  requirement: !ruby/object:Gem::Requirement
    requirements:
    - - '='
      - !ruby/object:Gem::Version
        version: 1.0.0
  type: :runtime
  prerelease: false
- !ruby/object:Gem::Dependency
  name: rake
  requirement: !ruby/object:Gem::Requirement
    requirements:
    - - ">="
      - !ruby/object:Gem::Version
        version: '12.0'
  type: :development
  prerelease: false
"#;
        let deps = RubygemsHandler::parse_gemspec_yaml(yaml)
            .unwrap()
            .dependencies
            .expect("dependencies");
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0].name, "dtf-dep");
        assert_eq!(deps[0].requirements, "= 1.0.0");
        assert_eq!(deps[0].dep_type, "runtime");
        assert_eq!(deps[1].name, "rake");
        assert_eq!(deps[1].requirements, ">= 12.0");
        assert_eq!(deps[1].dep_type, "development");
    }

    #[test]
    fn test_parse_gemspec_dependencies_alias_bomb_bounded() {
        // A YAML anchor/alias "billion laughs": ~0.5 KB of source that libyaml
        // would expand to ~9^7 (~4.7M) nodes if parsed. The pre-scan must reject
        // it before serde_yaml runs, so dependencies are simply left unset
        // (fail-closed, the push still succeeds) and it returns near-instantly.
        let bomb = r#"--- !ruby/object:Gem::Specification
name: evil
a: &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]
b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]
c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]
d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]
e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]
f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]
g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f]
dependencies: [*g,*g,*g,*g,*g,*g,*g,*g,*g]
"#;
        let start = std::time::Instant::now();
        let spec = RubygemsHandler::parse_gemspec_yaml(bomb).unwrap();
        let elapsed = start.elapsed();
        assert!(
            spec.dependencies.is_none(),
            "alias-bomb must be rejected (deps unset)"
        );
        assert!(
            elapsed < std::time::Duration::from_millis(100),
            "alias-bomb handling must stay bounded, took {:?}",
            elapsed
        );
    }

    #[test]
    fn test_yaml_anchor_scan_detects_indicators() {
        // Structural anchors, aliases and merge keys are all rejected.
        assert!(yaml_uses_anchors_or_aliases("a: &anchor 1\n"));
        assert!(yaml_uses_anchors_or_aliases("a: *alias\n"));
        assert!(yaml_uses_anchors_or_aliases("deps: [*a, *b]\n"));
        assert!(yaml_uses_anchors_or_aliases("foo:\n  <<: bar\n"));
        assert!(yaml_uses_anchors_or_aliases("- &x 1\n"));
    }

    #[test]
    fn test_yaml_anchor_scan_no_false_positive_in_scalars() {
        // `&`/`*`/`<<` inside scalar *values* are literal text, not indicators.
        assert!(!yaml_uses_anchors_or_aliases(
            "name: dtf\nsummary: Fast & simple; uses *globs* and a << b\n"
        ));
        assert!(!yaml_uses_anchors_or_aliases(
            "desc: \"has & and * and << inside\"\n"
        ));
        assert!(!yaml_uses_anchors_or_aliases(
            "desc: 'has & and * inside'\n"
        ));
        // A multi-line block scalar whose body has markdown `*` bullets is fine.
        assert!(!yaml_uses_anchors_or_aliases(
            "description: |\n  Features:\n  * fast\n  * simple\nname: foo\n"
        ));
        // A physically wrapped double-quoted scalar spanning two lines is fine.
        assert!(!yaml_uses_anchors_or_aliases(
            "description: \"long line that\n  wraps & keeps *going\"\nname: foo\n"
        ));
        // `>=` requirement values must not be mistaken for a block scalar header.
        assert!(!yaml_uses_anchors_or_aliases("requirement: >= 1.0\n"));
    }

    #[test]
    fn test_parse_gemspec_dependencies_scalar_specials_still_parse() {
        // Real deps must still parse even when other fields carry literal
        // `&`/`*` in their values (guards against an over-eager pre-scan).
        let yaml = r#"--- !ruby/object:Gem::Specification
name: dtf-app
summary: Fast & simple; uses *globs*
dependencies:
- !ruby/object:Gem::Dependency
  name: dtf-dep
  requirement: !ruby/object:Gem::Requirement
    requirements:
    - - '='
      - !ruby/object:Gem::Version
        version: 1.0.0
  type: :runtime
  prerelease: false
"#;
        let deps = RubygemsHandler::parse_gemspec_yaml(yaml)
            .unwrap()
            .dependencies
            .expect("real deps still parse");
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "dtf-dep");
        assert_eq!(deps[0].requirements, "= 1.0.0");
        assert_eq!(deps[0].dep_type, "runtime");
    }

    #[test]
    fn test_quick_spec_with_dependency_wire() {
        // A dependency must materialize as a `Gem::Dependency` object (`o`) with
        // its `Gem::Requirement`/`Gem::Version` inside the field array.
        let spec = GemSpec {
            name: "dtf-app".into(),
            version: "1.0.0".into(),
            dependencies: Some(vec![GemDependency {
                name: "dtf-dep".into(),
                requirements: "= 1.0.0".into(),
                dep_type: "runtime".into(),
            }]),
            ..Default::default()
        };
        let got = marshal_quick_spec(&spec);
        let contains = |needle: &[u8]| got.windows(needle.len()).any(|w| w == needle);
        assert!(contains(b"Gem::Dependency"));
        assert!(contains(b"dtf-dep"));
        assert!(contains(b"runtime"));
        assert!(contains(b"Gem::Requirement"));
    }

    #[test]
    fn unrelated_gemspec_fields_survive_malformed_contact_7695() {
        let yaml = r#"--- !ruby/object:Gem::Specification
name: demo
version: 1.0.0
authors: Alice
email: {unexpected: true}
licenses: [MIT]
required_ruby_version: '>= 3.4'
dependencies:
- !ruby/object:Gem::Dependency
  name: rack
  requirement: !ruby/object:Gem::Requirement
    requirements:
    - - "~>"
      - !ruby/object:Gem::Version
        version: "2.0"
"#;
        let spec = RubygemsHandler::parse_gemspec_yaml(yaml).unwrap();
        assert_eq!(spec.authors.unwrap(), ["Alice"]);
        assert!(spec.email.is_none());
        assert_eq!(spec.licenses.unwrap(), ["MIT"]);
        assert_eq!(spec.required_ruby_version.as_deref(), Some(">= 3.4"));
        assert_eq!(spec.dependencies.unwrap()[0].requirements, "~> 2.0");
    }

    #[test]
    fn test_gemspec_metadata_preserves_scalar_and_array_email_7695() {
        let yaml = r#"--- !ruby/object:Gem::Specification
name: demo
version: !ruby/object:Gem::Version
  version: 1.0.0
authors:
- Example Author
- Another Author
licenses: [MIT, Apache-2.0]
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '2.5'
  - - "<"
    - !ruby/object:Gem::Version
      version: '4.0'
"#;
        for (email_yaml, email_json) in [
            (
                "author@example.test",
                serde_json::json!("author@example.test"),
            ),
            (
                "[author@example.test, other@example.test]",
                serde_json::json!(["author@example.test", "other@example.test"]),
            ),
        ] {
            let spec = RubygemsHandler::parse_gemspec_yaml(&format!("{yaml}email: {email_yaml}\n"))
                .expect("valid gemspec");
            let json = serde_json::to_value(&spec).unwrap();
            assert_eq!(json["emails"], email_json);
            assert!(
                json.get("email").is_none(),
                "servers up to 1.13.10 cannot read a list there"
            );
            assert_eq!(
                json["authors"],
                serde_json::json!(["Example Author", "Another Author"])
            );
            assert_eq!(json["licenses"], serde_json::json!(["MIT", "Apache-2.0"]));
            assert_eq!(json["required_ruby_version"], ">= 2.5, < 4.0");
            let round_trip: GemSpec = serde_json::from_value(json).unwrap();
            assert_eq!(round_trip.email, spec.email);
        }

        // Metadata written before the key was renamed.
        let stored: GemSpec = serde_json::from_value(serde_json::json!({
            "name": "demo", "version": "1.0.0", "email": "author@example.test",
        }))
        .unwrap();
        assert_eq!(
            stored.email,
            Some(GemEmail::Single("author@example.test".to_string()))
        );
    }

    /// A real `specs.4.8.gz` written by Ruby 3.3 / RubyGems 3.5
    /// (`tests/fixtures/rubygems-specs-ruby33.rb`). Its shared `"ruby"` String
    /// and interned `Gem::Version` come out as `@` object links.
    const RUBY_SPECS_GZ: &[u8] =
        include_bytes!("../../tests/fixtures/rubygems-specs-ruby33.4.8.gz");

    fn gunzip(data: &[u8]) -> Vec<u8> {
        use std::io::Read;
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(data)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    fn owned(entries: &[SpecEntry]) -> Vec<(String, String, String)> {
        entries
            .iter()
            .map(|(n, v, p)| (n.to_string(), v.to_string(), p.to_string()))
            .collect()
    }

    fn triple(n: &str, v: &str, p: &str) -> (String, String, String) {
        (n.to_string(), v.to_string(), p.to_string())
    }

    #[test]
    fn test_unmarshal_real_ruby_specs_resolves_object_links_4280() {
        let raw = gunzip(RUBY_SPECS_GZ);
        assert!(
            raw.contains(&b'@'),
            "fixture must exercise Marshal object links"
        );
        let got = unmarshal_specs_index(&raw).expect("real Ruby specs index decodes");
        assert_eq!(
            owned(&got),
            vec![
                triple("rake", "13.2.1", "ruby"),
                triple("rake", "13.2.1", "java"),
                triple("rake", "13.0.0", "ruby"),
                triple("rails", "7.1.0", "ruby"),
                triple("nokogiri", "1.16.0", "x86_64-linux"),
                triple("private-gem", "9.9.9", "ruby"),
            ]
        );
    }

    #[test]
    fn test_unmarshal_roundtrips_our_encoder() {
        let specs = vec![
            triple("dtf-marker", "1.0.0", "ruby"),
            triple("other-gem", "2.1.3.beta1", "java"),
        ];
        let got = unmarshal_specs_index(&marshal_specs_index(&specs)).unwrap();
        assert_eq!(owned(&got), specs);
        let empty = unmarshal_specs_index(&marshal_specs_index::<String>(&[])).unwrap();
        assert!(empty.is_empty());
    }

    #[test]
    fn test_unmarshal_long_encodings_match_ruby_r_long() {
        // (bytes after the type tag, expected value) per marshal.c w_long.
        let cases: &[(&[u8], i64)] = &[
            (&[0x00], 0),
            (&[0x06], 1),
            (&[0x7f], 122),
            (&[0x01, 0x7b], 123),
            (&[0x02, 0x00, 0x01], 256),
            (&[0xfa], -1),
            (&[0x80], -123),
            (&[0xff, 0x84], -124),
            (&[0xfe, 0x00, 0xff], -256),
        ];
        for (bytes, want) in cases {
            let mut data = vec![0x04, 0x08];
            data.extend_from_slice(bytes);
            let mut r = MarshalReader::new(&data).unwrap();
            assert_eq!(r.long().unwrap(), *want, "bytes {bytes:02x?}");
        }
    }

    #[test]
    fn test_unmarshal_skips_values_a_specs_index_may_carry() {
        // A triple whose fields carry extra, valid Marshal: nil, true/false,
        // fixnum, a float, a bignum, a hash, a non-Version user object and a
        // symbol inside an array, plus a link to an opaque slot.
        let mut data = vec![0x04, 0x08, b'[', 0x06, b'[', 0x09];
        data.extend_from_slice(b"\"\x09rake"); // "rake" (no ivars)
        data.extend_from_slice(b"\"\x0a1.0.0"); // version as plain String
        data.extend_from_slice(b"\"\x09ruby");
        data.extend_from_slice(b"[\x0f0TFi\x06"); // 10 extras: nil, true, false, 1
        data.extend_from_slice(b"f\x081.5"); // float
        data.extend_from_slice(b"l+\x06\x01\x00"); // bignum
        data.extend_from_slice(b"{\x06:\x06ki\x07"); // {:k => 2}
        data.extend_from_slice(b"U:\x08Foo[\x00"); // non-Version user object
        data.extend_from_slice(b";\x00"); // symlink to :k
        data.extend_from_slice(b"@\x06"); // link to an opaque slot
        let got = unmarshal_specs_index(&data);
        // Every extra parsed; the entry is rejected only for its shape.
        assert!(got.unwrap_err().contains("not a [name, version, platform]"));

        let mut ok = vec![0x04, 0x08, b'[', 0x06, b'[', 0x08];
        ok.extend_from_slice(b"\"\x09rake\"\x0a1.0.0\"\x09ruby");
        assert_eq!(
            owned(&unmarshal_specs_index(&ok).unwrap()),
            vec![triple("rake", "1.0.0", "ruby")]
        );
    }

    #[test]
    fn test_unmarshal_rejects_malformed_streams() {
        let raw = gunzip(RUBY_SPECS_GZ);
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("json", b"[]".to_vec(), "not a Ruby Marshal 4.8"),
            ("not array", vec![0x04, 0x08, b'0'], "not a Marshal Array"),
            ("truncated", raw[..raw.len() - 3].to_vec(), "truncated"),
            (
                "trailing",
                [raw.as_slice(), b"0"].concat(),
                "trailing bytes",
            ),
            (
                "entry not array",
                vec![0x04, 0x08, b'[', 0x06, b'0'],
                "is not an Array",
            ),
            (
                "dangling link",
                vec![0x04, 0x08, b'[', 0x06, b'@', 0x07],
                "dangling Marshal object link",
            ),
            (
                "dangling symlink",
                vec![0x04, 0x08, b'[', 0x06, b';', 0x06],
                "dangling Marshal symlink",
            ),
            (
                "bad version",
                vec![0x04, 0x08, b'[', 0x06, b'U', b':', 0x11]
                    .into_iter()
                    .chain(b"Gem::Version0".iter().copied())
                    .collect(),
                "malformed Gem::Version",
            ),
            (
                "unsupported type",
                vec![0x04, 0x08, b'[', 0x06, b'o'],
                "unsupported Marshal type",
            ),
            (
                "huge length",
                vec![0x04, 0x08, b'[', 0x04, 0xff, 0xff, 0xff, 0x7f],
                "invalid Marshal length",
            ),
            (
                "class not a symbol",
                vec![0x04, 0x08, b'[', 0x06, b'U', b'0'],
                "expected a Marshal symbol",
            ),
        ];
        for (label, data, want) in cases {
            let err = unmarshal_specs_index(&data).expect_err(label);
            assert!(err.contains(want), "{label}: {err}");
        }

        let mut deep = vec![0x04, 0x08, b'['];
        for _ in 0..40 {
            deep.extend_from_slice(&[0x06, b'[']);
        }
        deep.push(0x00);
        let err = unmarshal_specs_index(&deep).unwrap_err();
        assert!(err.contains("nests too deeply"), "{err}");
    }
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    // ========================================================================
    // parse_gem_filename tests
    // ========================================================================

    #[test]
    fn test_parse_gem_filename() {
        let (name, version, platform) =
            RubygemsHandler::parse_gem_filename("rails-7.0.8.gem").unwrap();
        assert_eq!(name, "rails");
        assert_eq!(version, "7.0.8");
        assert_eq!(platform, None);
    }

    #[test]
    fn test_parse_gem_filename_with_platform() {
        let (name, version, platform) =
            RubygemsHandler::parse_gem_filename("nokogiri-1.15.4-x86_64-linux.gem").unwrap();
        assert_eq!(name, "nokogiri");
        assert_eq!(version, "1.15.4");
        assert_eq!(platform, Some("x86_64-linux".to_string()));
    }

    #[test]
    fn test_parse_gem_filename_hyphenated() {
        let (name, version, platform) =
            RubygemsHandler::parse_gem_filename("aws-sdk-s3-1.140.0.gem").unwrap();
        assert_eq!(name, "aws-sdk-s3");
        assert_eq!(version, "1.140.0");
        assert_eq!(platform, None);
    }

    #[test]
    fn test_parse_gem_filename_java_platform() {
        let (name, version, platform) =
            RubygemsHandler::parse_gem_filename("jruby-openssl-0.14.0-java.gem").unwrap();
        assert_eq!(name, "jruby-openssl");
        assert_eq!(version, "0.14.0");
        assert_eq!(platform, Some("java".to_string()));
    }

    #[test]
    fn test_parse_gem_filename_mingw32_platform() {
        let (name, version, platform) =
            RubygemsHandler::parse_gem_filename("ffi-1.15.5-x86-mingw32.gem").unwrap();
        assert_eq!(name, "ffi");
        assert_eq!(version, "1.15.5");
        assert_eq!(platform, Some("x86-mingw32".to_string()));
    }

    #[test]
    fn test_parse_gem_filename_arm64_darwin() {
        let (name, version, platform) =
            RubygemsHandler::parse_gem_filename("grpc-1.50.0-arm64-darwin.gem").unwrap();
        assert_eq!(name, "grpc");
        assert_eq!(version, "1.50.0");
        assert_eq!(platform, Some("arm64-darwin".to_string()));
    }

    #[test]
    fn test_parse_gem_filename_no_hyphen() {
        // Only one part (no hyphen), should fail
        let result = RubygemsHandler::parse_gem_filename("singlename.gem");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_gem_filename_no_version_digits() {
        // All parts start with non-digit: name_parts takes everything, version_parts empty
        let result = RubygemsHandler::parse_gem_filename("abc-def-ghi.gem");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_gem_filename_simple_version() {
        let (name, version, platform) =
            RubygemsHandler::parse_gem_filename("rake-13.0.6.gem").unwrap();
        assert_eq!(name, "rake");
        assert_eq!(version, "13.0.6");
        assert_eq!(platform, None);
    }

    #[test]
    fn test_parse_gem_filename_prerelease_version() {
        let (name, version, platform) =
            RubygemsHandler::parse_gem_filename("rails-7.1.0.beta1.gem").unwrap();
        assert_eq!(name, "rails");
        // "7.1.0.beta1" - after splitting on '-', "7" starts the version,
        // then "beta1" doesn't match version start so it becomes part of version
        // Actually "7.1.0.beta1" is a single part after "rails" with no extra hyphens
        assert_eq!(version, "7.1.0.beta1");
        assert_eq!(platform, None);
    }

    // ========================================================================
    // parse_gemspec_name tests (indirectly via parse_gem_filename)
    // ========================================================================

    #[test]
    fn test_parse_gemspec_name_version_starts_with_digit() {
        // The version detection looks for a part starting with an ASCII digit
        let (name, version, _) = RubygemsHandler::parse_gem_filename("my-gem-2.0.gem").unwrap();
        assert_eq!(name, "my-gem");
        assert_eq!(version, "2.0");
    }

    // ========================================================================
    // is_platform tests (indirectly via parse_gem_filename)
    // ========================================================================

    #[test]
    fn test_is_platform_known() {
        assert!(RubygemsHandler::is_platform("java"));
        assert!(RubygemsHandler::is_platform("jruby"));
        assert!(RubygemsHandler::is_platform("mswin32"));
        assert!(RubygemsHandler::is_platform("mswin64"));
        assert!(RubygemsHandler::is_platform("mingw32"));
        assert!(RubygemsHandler::is_platform("mingw64"));
        assert!(RubygemsHandler::is_platform("x86-mingw32"));
        assert!(RubygemsHandler::is_platform("x64-mingw32"));
        assert!(RubygemsHandler::is_platform("x86_64-linux"));
        assert!(RubygemsHandler::is_platform("x86-linux"));
        assert!(RubygemsHandler::is_platform("aarch64-linux"));
        assert!(RubygemsHandler::is_platform("arm64-darwin"));
        assert!(RubygemsHandler::is_platform("x86_64-darwin"));
    }

    #[test]
    fn test_is_platform_ruby() {
        // "ruby" is in the known list
        assert!(RubygemsHandler::is_platform("ruby"));
    }

    #[test]
    fn test_is_platform_unknown_no_hyphen() {
        // No hyphen and not in known list, first char doesn't matter
        assert!(!RubygemsHandler::is_platform("something"));
    }

    #[test]
    fn test_is_platform_pattern_match_with_hyphen() {
        // Has a hyphen and first char is not a digit -> treated as platform
        assert!(RubygemsHandler::is_platform("unknown-os"));
    }

    #[test]
    fn test_is_platform_digit_start_with_hyphen() {
        // First char is a digit and has a hyphen; returns false (unless it matches known)
        assert!(!RubygemsHandler::is_platform("1-something"));
    }

    // ========================================================================
    // parse_path tests
    // ========================================================================

    #[test]
    fn test_parse_path_gem() {
        let info = RubygemsHandler::parse_path("gems/rails-7.0.8.gem").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::Gem));
        assert_eq!(info.name, Some("rails".to_string()));
        assert_eq!(info.version, Some("7.0.8".to_string()));
    }

    #[test]
    fn test_parse_path_specs() {
        let info = RubygemsHandler::parse_path("specs.4.8.gz").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::Specs));
        assert!(info.name.is_none());
    }

    #[test]
    fn test_parse_path_specs_uncompressed() {
        let info = RubygemsHandler::parse_path("specs.4.8").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::Specs));
    }

    #[test]
    fn test_parse_path_latest_specs() {
        let info = RubygemsHandler::parse_path("latest_specs.4.8.gz").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::LatestSpecs));
    }

    #[test]
    fn test_parse_path_prerelease_specs() {
        let info = RubygemsHandler::parse_path("prerelease_specs.4.8.gz").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::PrereleaseSpecs));
    }

    #[test]
    fn test_parse_path_prerelease_specs_uncompressed() {
        let info = RubygemsHandler::parse_path("prerelease_specs.4.8").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::PrereleaseSpecs));
    }

    #[test]
    fn test_parse_path_quick_index() {
        let info = RubygemsHandler::parse_path("quick/Marshal.4.8/rails-7.0.8.gemspec.rz").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::QuickIndex));
        assert_eq!(info.name, Some("rails".to_string()));
        assert_eq!(info.version, Some("7.0.8".to_string()));
    }

    #[test]
    fn test_parse_path_quick_index_with_platform() {
        let info = RubygemsHandler::parse_path(
            "quick/Marshal.4.8/nokogiri-1.15.4-x86_64-linux.gemspec.rz",
        )
        .unwrap();
        assert!(matches!(info.operation, RubygemsOperation::QuickIndex));
        assert_eq!(info.name, Some("nokogiri".to_string()));
        assert_eq!(info.version, Some("1.15.4".to_string()));
        assert_eq!(info.platform, Some("x86_64-linux".to_string()));
    }

    #[test]
    fn test_parse_path_api() {
        let info = RubygemsHandler::parse_path("api/v1/gems/rails.json").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::GemInfo));
        assert_eq!(info.name, Some("rails".to_string()));
    }

    #[test]
    fn test_parse_path_api_versions() {
        let info = RubygemsHandler::parse_path("api/v1/versions/rails.json").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::Versions));
        assert_eq!(info.name, Some("rails".to_string()));
    }

    #[test]
    fn test_parse_path_api_dependencies() {
        let info = RubygemsHandler::parse_path("api/v1/dependencies").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::Dependencies));
        assert!(info.name.is_none());
    }

    #[test]
    fn test_parse_path_api_dependencies_with_query() {
        let info = RubygemsHandler::parse_path("api/v1/dependencies?gems=rails").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::Dependencies));
    }

    #[test]
    fn test_parse_path_invalid() {
        let result = RubygemsHandler::parse_path("unknown/path/here");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_path_leading_slash() {
        let info = RubygemsHandler::parse_path("/gems/rails-7.0.8.gem").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::Gem));
        assert_eq!(info.name, Some("rails".to_string()));
    }

    #[test]
    fn test_parse_path_direct_gem_file() {
        // A path ending in .gem but not under gems/ directory
        let info = RubygemsHandler::parse_path("some/path/rake-13.0.gem").unwrap();
        assert!(matches!(info.operation, RubygemsOperation::Gem));
        assert_eq!(info.name, Some("rake".to_string()));
    }

    // ========================================================================
    // parse_gemspec_yaml tests
    // ========================================================================

    #[test]
    fn test_parse_gemspec_yaml_basic() {
        let content = r#"---
name: rails
version: 7.0.8
summary: Full-stack web framework
description: Ruby on Rails framework
homepage: https://rubyonrails.org
license: MIT
"#;
        let spec = RubygemsHandler::parse_gemspec_yaml(content).unwrap();
        assert_eq!(spec.name, "rails");
        assert_eq!(spec.version, "7.0.8");
        assert_eq!(spec.summary, Some("Full-stack web framework".to_string()));
        assert_eq!(
            spec.description,
            Some("Ruby on Rails framework".to_string())
        );
        assert_eq!(spec.homepage, Some("https://rubyonrails.org".to_string()));
        assert_eq!(spec.license, Some("MIT".to_string()));
        assert!(spec.licenses.is_none());
        assert_eq!(generate_gem_info(&spec, "digest", 0).licenses, ["MIT"]);
        assert!(marshal_quick_spec(&spec).windows(3).any(|s| s == b"MIT"));
    }

    #[test]
    fn test_parse_gemspec_yaml_ruby_object_version() {
        let content = r#"---
name: mygem
version: !ruby/object:Gem::Version
  version: 2.3.1
summary: A gem
"#;
        let spec = RubygemsHandler::parse_gemspec_yaml(content).unwrap();
        assert_eq!(spec.name, "mygem");
        assert_eq!(spec.version, "2.3.1");
    }

    #[test]
    fn test_parse_gemspec_yaml_quoted_values() {
        let content = r#"---
name: "my-gem"
version: "1.0.0"
summary: "A quoted summary"
"#;
        let spec = RubygemsHandler::parse_gemspec_yaml(content).unwrap();
        assert_eq!(spec.name, "my-gem");
        assert_eq!(spec.version, "1.0.0");
        assert_eq!(spec.summary, Some("A quoted summary".to_string()));
    }

    #[test]
    fn test_parse_gemspec_yaml_missing_name() {
        let content = "---\nversion: 1.0.0\nsummary: No name\n";
        let result = RubygemsHandler::parse_gemspec_yaml(content);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_gemspec_yaml_empty() {
        let result = RubygemsHandler::parse_gemspec_yaml("");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_gemspec_yaml_with_platform() {
        let content = "---\nname: mygem\nversion: 1.0.0\nplatform: x86_64-linux\n";
        let spec = RubygemsHandler::parse_gemspec_yaml(content).unwrap();
        assert_eq!(spec.platform, Some("x86_64-linux".to_string()));
    }

    #[test]
    fn test_parse_gemspec_yaml_platform_ruby_ignored() {
        let content = "---\nname: mygem\nversion: 1.0.0\nplatform: ruby\n";
        let spec = RubygemsHandler::parse_gemspec_yaml(content).unwrap();
        assert_eq!(spec.platform, None);
    }

    #[test]
    fn test_parse_gemspec_yaml_empty_platform() {
        let content = "---\nname: mygem\nversion: 1.0.0\nplatform: \n";
        let spec = RubygemsHandler::parse_gemspec_yaml(content).unwrap();
        assert_eq!(spec.platform, None);
    }

    #[test]
    fn test_parse_gemspec_yaml_comments_and_blank_lines() {
        let content = r#"---
# This is a comment
name: mygem

version: 1.0.0
# Another comment
summary: A summary
"#;
        let spec = RubygemsHandler::parse_gemspec_yaml(content).unwrap();
        assert_eq!(spec.name, "mygem");
        assert_eq!(spec.version, "1.0.0");
    }

    #[test]
    fn test_parse_gemspec_yaml_plain_version_no_ruby_object() {
        let content = "---\nname: simplgem\nversion: 3.2.1\n";
        let spec = RubygemsHandler::parse_gemspec_yaml(content).unwrap();
        assert_eq!(spec.version, "3.2.1");
    }

    #[test]
    fn test_parse_gemspec_yaml_single_quoted_version() {
        let content = "---\nname: mygem\nversion: '4.5.6'\n";
        let spec = RubygemsHandler::parse_gemspec_yaml(content).unwrap();
        assert_eq!(spec.version, "4.5.6");
    }

    // ========================================================================
    // generate_gem_info tests
    // ========================================================================

    #[test]
    fn test_generate_gem_info_basic() {
        let gemspec = GemSpec {
            name: "mygem".to_string(),
            version: "1.0.0".to_string(),
            platform: None,
            authors: Some(vec!["Alice".to_string(), "Bob".to_string()]),
            email: None,
            summary: Some("A gem".to_string()),
            description: Some("A longer description".to_string()),
            homepage: Some("https://example.com".to_string()),
            license: Some("MIT".to_string()),
            licenses: Some(vec!["MIT".to_string()]),
            required_ruby_version: None,
            dependencies: None,
        };
        let info = generate_gem_info(&gemspec, "sha256hash", 100);
        assert_eq!(info.name, "mygem");
        assert_eq!(info.version, "1.0.0");
        assert_eq!(info.authors, "Alice, Bob");
        assert_eq!(info.info, "A longer description");
        assert_eq!(info.licenses, vec!["MIT".to_string()]);
        assert_eq!(info.homepage_uri, Some("https://example.com".to_string()));
        assert_eq!(info.sha, Some("sha256hash".to_string()));
        assert_eq!(info.downloads, 100);
        assert_eq!(info.version_downloads, 100);
    }

    #[test]
    fn test_generate_gem_info_no_authors() {
        let gemspec = GemSpec {
            name: "mygem".to_string(),
            version: "1.0.0".to_string(),
            ..Default::default()
        };
        let info = generate_gem_info(&gemspec, "hash", 0);
        assert_eq!(info.authors, "");
        assert_eq!(info.info, "");
        assert!(info.licenses.is_empty());
        assert!(info.homepage_uri.is_none());
    }

    #[test]
    fn test_generate_gem_info_with_platform() {
        let gemspec = GemSpec {
            name: "native-gem".to_string(),
            version: "2.0.0".to_string(),
            platform: Some("x86_64-linux".to_string()),
            ..Default::default()
        };
        let info = generate_gem_info(&gemspec, "h", 50);
        assert_eq!(info.platform, Some("x86_64-linux".to_string()));
    }

    // ========================================================================
    // RubygemsHandler::new / Default tests
    // ========================================================================

    #[test]
    fn test_rubygems_handler_new() {
        let _handler = RubygemsHandler::new();
    }

    #[test]
    fn test_rubygems_handler_default() {
        let _handler = RubygemsHandler;
    }

    // ------------------------------------------------------------------
    // package_name_from_gem_filename / is_valid_rubygems_name
    // (#1217 follow-up, ak-hv3s shadowing guard)
    // ------------------------------------------------------------------

    #[test]
    fn test_package_name_from_gem_filename_simple() {
        assert_eq!(
            package_name_from_gem_filename("rails-7.0.8.gem"),
            Some("rails".to_string())
        );
    }

    #[test]
    fn test_package_name_from_gem_filename_hyphenated_name() {
        assert_eq!(
            package_name_from_gem_filename("aws-sdk-s3-1.140.0.gem"),
            Some("aws-sdk-s3".to_string())
        );
    }

    // ------------------------------------------------------------------
    // coordinates_from_gem_filename — spec-index download-URL coherence
    // for bare-path generic uploads (#2754)
    // ------------------------------------------------------------------

    #[test]
    fn test_coordinates_from_gem_filename_simple() {
        assert_eq!(
            coordinates_from_gem_filename("rails-7.0.8.gem"),
            Some(("rails".to_string(), "7.0.8".to_string()))
        );
    }

    #[test]
    fn test_coordinates_from_gem_filename_hyphenated_name() {
        assert_eq!(
            coordinates_from_gem_filename("aws-sdk-s3-1.140.0.gem"),
            Some(("aws-sdk-s3".to_string(), "1.140.0".to_string()))
        );
    }

    /// #4645: a gem name may itself contain a hyphen-digit segment
    /// (`qa-gem-2`), so the version starts at the LAST hyphen followed by a
    /// digit-leading segment, not the first. A platform suffix carrying an OS
    /// version (`x86_64-darwin-19`) must not be mistaken for the version.
    #[test]
    fn test_coordinates_from_gem_filename_table_4645() {
        let cases: &[(&str, Option<(&str, &str)>)] = &[
            ("qa-gem-2-1.0.0.gem", Some(("qa-gem-2", "1.0.0"))),
            ("my-gem-2-1.0.0.gem", Some(("my-gem-2", "1.0.0"))),
            ("rails-7.1.0.beta1.gem", Some(("rails", "7.1.0.beta1"))),
            ("rails-7.0.8.gem", Some(("rails", "7.0.8"))),
            ("aws-sdk-s3-1.140.0.gem", Some(("aws-sdk-s3", "1.140.0"))),
            ("oauth2-2.0.9.gem", Some(("oauth2", "2.0.9"))),
            ("net-http2-0-1.2.3.gem", Some(("net-http2-0", "1.2.3"))),
            (
                "nokogiri-1.15.4-x86_64-linux.gem",
                Some(("nokogiri", "1.15.4")),
            ),
            (
                "libv8-8.4.255.0-x86_64-darwin-19.gem",
                Some(("libv8", "8.4.255.0")),
            ),
            ("ffi-1.15.5-java.gem", Some(("ffi", "1.15.5"))),
            ("archive.tar.gz", None),
            ("noversion.gem", None),
        ];
        for (filename, want) in cases {
            let got = coordinates_from_gem_filename(filename);
            let want = want.map(|(n, v)| (n.to_string(), v.to_string()));
            assert_eq!(got, want, "coordinates for {filename}");
        }
    }

    /// #4645: the shadowing-guard name parser follows the same rule.
    #[test]
    fn test_package_name_from_gem_filename_hyphen_digit_name_4645() {
        assert_eq!(
            package_name_from_gem_filename("qa-gem-2-1.0.0.gem").as_deref(),
            Some("qa-gem-2")
        );
        assert_eq!(
            package_name_from_gem_filename("libv8-8.4.255.0-x86_64-darwin-19.gem").as_deref(),
            Some("libv8")
        );
    }

    #[test]
    fn test_coordinates_from_gem_filename_not_a_gem() {
        // Arbitrary bare-path object → no coordinates to derive.
        assert_eq!(coordinates_from_gem_filename("archive.tar.gz"), None);
    }

    #[test]
    fn test_package_name_from_gem_filename_uppercase_extension() {
        // Load-bearing case-insensitive match: an attacker requesting
        // `RAILS-7.gem` vs `rails-7.gem` must not bypass the guard.
        assert_eq!(
            package_name_from_gem_filename("rails-7.0.gem"),
            Some("rails".to_string())
        );
        assert_eq!(
            package_name_from_gem_filename("RAILS-7.0.GEM"),
            Some("rails".to_string())
        );
    }

    #[test]
    fn test_package_name_from_gem_filename_no_extension() {
        assert_eq!(package_name_from_gem_filename("rails-7.0.8"), None);
    }

    #[test]
    fn test_package_name_from_gem_filename_empty_name_rejected() {
        assert_eq!(package_name_from_gem_filename("-7.0.0.gem"), None);
        assert_eq!(package_name_from_gem_filename(""), None);
    }

    #[test]
    fn test_package_name_from_gem_filename_rejects_path_traversal() {
        // The path-traversal-shaped names must not parse as gem names.
        assert_eq!(package_name_from_gem_filename("../-1.0.0.gem"), None);
        assert_eq!(package_name_from_gem_filename("a/b-1.0.0.gem"), None);
        assert_eq!(package_name_from_gem_filename("..%2f-1.0.0.gem"), None);
    }

    #[test]
    fn test_package_name_from_gem_filename_rejects_unicode() {
        // Non-ASCII names must be rejected so SQL `LOWER()` (ASCII-only)
        // does not produce a different result than the parser's ASCII
        // lowercasing.
        assert_eq!(
            package_name_from_gem_filename("rails\u{043e}-7.0.gem"),
            None
        );
    }

    #[test]
    fn test_is_valid_rubygems_name_accepts_real_world_gems() {
        assert!(is_valid_rubygems_name("rails"));
        assert!(is_valid_rubygems_name("aws-sdk-s3"));
        assert!(is_valid_rubygems_name("nokogiri"));
        assert!(is_valid_rubygems_name("rubocop_rake"));
        assert!(is_valid_rubygems_name("a"));
    }

    #[test]
    fn test_is_valid_rubygems_name_rejects_invalid() {
        assert!(!is_valid_rubygems_name(""));
        assert!(!is_valid_rubygems_name("-rails"));
        assert!(!is_valid_rubygems_name(".rails"));
        assert!(!is_valid_rubygems_name("rails space"));
        assert!(!is_valid_rubygems_name("rails/slash"));
    }

    /// Build a `.gem` (plain tar) whose `metadata.gz` holds `yaml` gzip-encoded.
    fn gem_with_metadata(yaml: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(yaml).unwrap();
        let metadata_gz = gz.finish().unwrap();

        let mut builder = tar::Builder::new(Vec::new());
        let mut header = tar::Header::new_gnu();
        header.set_size(metadata_gz.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, "metadata.gz", &metadata_gz[..])
            .unwrap();
        builder.finish().unwrap();
        builder.into_inner().unwrap()
    }

    /// #2556 regression: a normal `.gem` still parses its gemspec.
    #[test]
    fn test_extract_gemspec_normal_2556() {
        let gem = gem_with_metadata(
            b"--- !ruby/object:Gem::Specification\nname: rails\nversion: 7.1.0\n",
        );
        let spec = RubygemsHandler::extract_gemspec(&gem).expect("normal gem parses");
        assert_eq!(spec.name, "rails");
    }

    /// #2561: `validate` and `parse_metadata` on a gem path still decode the
    /// gemspec through the permit-scoped decode (uncontended path).
    #[tokio::test]
    async fn test_validate_and_parse_metadata_gem_2561() {
        let gem = gem_with_metadata(
            b"--- !ruby/object:Gem::Specification\nname: rails\nversion: 7.0.8\n",
        );
        let handler = RubygemsHandler::new();
        handler
            .validate("gems/rails-7.0.8.gem", &Bytes::from(gem.clone()))
            .await
            .expect("matching gem validates");
        let meta = handler
            .parse_metadata("gems/rails-7.0.8.gem", &Bytes::from(gem))
            .await
            .expect("parse_metadata succeeds");
        assert_eq!(meta["gemspec"]["name"], "rails");
    }

    /// #2556: a `.gem` whose `metadata.gz` inflates past the per-metadata cap is
    /// rejected mid-inflate (previously `read_to_end` + `read_to_string` were
    /// both unbounded). The compressed gem stays tiny.
    #[test]
    fn test_extract_gemspec_bomb_rejected_2556() {
        // ~9 MiB inflated gemspec YAML (> 8 MiB per-metadata cap), gzip of
        // repeated bytes compresses tiny.
        let mut yaml = b"--- !ruby/object:Gem::Specification\nname: bomb\nversion: 1\n".to_vec();
        yaml.extend(std::iter::repeat_n(b'#', 9 * 1024 * 1024));
        let gem = gem_with_metadata(&yaml);
        assert!(gem.len() < 256 * 1024, "compressed gem stays tiny");
        assert!(
            RubygemsHandler::extract_gemspec(&gem).is_err(),
            "gem metadata bomb must be rejected"
        );
    }
}
