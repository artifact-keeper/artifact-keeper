//! NuGet format handler.
//!
//! Implements NuGet v3 API for .NET packages.
//! Supports .nupkg files (ZIP archives with .nuspec metadata).

use async_trait::async_trait;
use bytes::Bytes;
use quick_xml::de::from_str;
use serde::{Deserialize, Serialize};
use std::io::Read;

use crate::error::{AppError, Result};
use crate::formats::FormatHandler;
use crate::models::repository::RepositoryFormat;

/// Read ceiling for the `.nuspec` entry of a `.nupkg`. Real manifests are a
/// few KiB (release notes included); 4 MiB is far above any of them.
const NUSPEC_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// The `.nuspec` nuget.org serves inside Newtonsoft.Json 12.0.1 (MIT), with
/// LF line endings. The real file also starts with a UTF-8 byte-order mark and
/// uses CRLF; [`real_world_nuspec`] puts both back. Test fixture (#4102):
/// every package `nuget pack` writes carries the XML declaration.
#[cfg(test)]
pub(crate) const NEWTONSOFT_JSON_12_0_1_NUSPEC: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
  <metadata minClientVersion="2.12">
    <id>Newtonsoft.Json</id>
    <version>12.0.1</version>
    <title>Json.NET</title>
    <authors>James Newton-King</authors>
    <owners>James Newton-King</owners>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
    <license type="expression">MIT</license>
    <licenseUrl>https://licenses.nuget.org/MIT</licenseUrl>
    <projectUrl>https://www.newtonsoft.com/json</projectUrl>
    <iconUrl>https://www.newtonsoft.com/content/images/nugeticon.png</iconUrl>
    <description>Json.NET is a popular high-performance JSON framework for .NET</description>
    <copyright>Copyright © James Newton-King 2008</copyright>
    <tags>json</tags>
    <repository type="git" url="https://github.com/JamesNK/Newtonsoft.Json" commit="509643a8952ce731e0207710c429ad6e67dc43db" />
    <dependencies>
      <group targetFramework=".NETFramework2.0" />
      <group targetFramework=".NETFramework3.5" />
      <group targetFramework=".NETFramework4.0" />
      <group targetFramework=".NETFramework4.5" />
      <group targetFramework=".NETPortable0.0-Profile259" />
      <group targetFramework=".NETPortable0.0-Profile328" />
      <group targetFramework=".NETStandard1.0">
        <dependency id="Microsoft.CSharp" version="4.3.0" exclude="Build,Analyzers" />
        <dependency id="NETStandard.Library" version="1.6.1" exclude="Build,Analyzers" />
        <dependency id="System.ComponentModel.TypeConverter" version="4.3.0" exclude="Build,Analyzers" />
        <dependency id="System.Runtime.Serialization.Primitives" version="4.3.0" exclude="Build,Analyzers" />
      </group>
      <group targetFramework=".NETStandard1.3">
        <dependency id="Microsoft.CSharp" version="4.3.0" exclude="Build,Analyzers" />
        <dependency id="NETStandard.Library" version="1.6.1" exclude="Build,Analyzers" />
        <dependency id="System.ComponentModel.TypeConverter" version="4.3.0" exclude="Build,Analyzers" />
        <dependency id="System.Runtime.Serialization.Formatters" version="4.3.0" exclude="Build,Analyzers" />
        <dependency id="System.Runtime.Serialization.Primitives" version="4.3.0" exclude="Build,Analyzers" />
        <dependency id="System.Xml.XmlDocument" version="4.3.0" exclude="Build,Analyzers" />
      </group>
      <group targetFramework=".NETStandard2.0" />
    </dependencies>
  </metadata>
</package>"#;

/// [`NEWTONSOFT_JSON_12_0_1_NUSPEC`] exactly as it ships: BOM, declaration,
/// CRLF line endings.
#[cfg(test)]
pub(crate) fn real_world_nuspec() -> String {
    format!(
        "\u{feff}{}",
        NEWTONSOFT_JSON_12_0_1_NUSPEC.replace('\n', "\r\n")
    )
}

/// NuGet format handler
pub struct NugetHandler;

impl NugetHandler {
    pub fn new() -> Self {
        Self
    }

    /// Parse NuGet path
    /// V3 API formats:
    ///   v3/index.json                           - Service index
    ///   v3/registration/<id>/index.json         - Package registration
    ///   v3/registration/<id>/<version>.json     - Version registration
    ///   v3/flatcontainer/<id>/index.json        - Package versions list
    ///   v3/flatcontainer/<id>/<version>/<file>  - Package content
    ///   v3-flatcontainer/<id>/<version>/<id>.<version>.nupkg
    pub fn parse_path(path: &str) -> Result<NugetPathInfo> {
        let path = path.trim_start_matches('/');

        // Service index
        if path == "v3/index.json" || path == "index.json" {
            return Ok(NugetPathInfo {
                id: None,
                version: None,
                operation: NugetOperation::ServiceIndex,
                filename: None,
            });
        }

        // Registration paths
        if path.starts_with("v3/registration/") || path.starts_with("registration/") {
            let rest = path
                .trim_start_matches("v3/")
                .trim_start_matches("registration/");
            let parts: Vec<&str> = rest.split('/').collect();

            if parts.len() >= 2 {
                let id = Self::normalize_id(parts[0]);

                if parts[1] == "index.json" {
                    return Ok(NugetPathInfo {
                        id: Some(id),
                        version: None,
                        operation: NugetOperation::PackageRegistration,
                        filename: None,
                    });
                } else if parts[1].ends_with(".json") {
                    let version = parts[1].trim_end_matches(".json").to_string();
                    return Ok(NugetPathInfo {
                        id: Some(id),
                        version: Some(version),
                        operation: NugetOperation::VersionRegistration,
                        filename: None,
                    });
                }
            }
        }

        // Flat container paths
        if path.starts_with("v3/flatcontainer/")
            || path.starts_with("flatcontainer/")
            || path.starts_with("v3-flatcontainer/")
        {
            let rest = path
                .trim_start_matches("v3/")
                .trim_start_matches("v3-")
                .trim_start_matches("flatcontainer/");
            let parts: Vec<&str> = rest.split('/').collect();

            if parts.len() >= 2 {
                let id = Self::normalize_id(parts[0]);

                if parts[1] == "index.json" {
                    return Ok(NugetPathInfo {
                        id: Some(id),
                        version: None,
                        operation: NugetOperation::PackageVersions,
                        filename: None,
                    });
                } else if parts.len() >= 3 {
                    let version = parts[1].to_string();
                    let filename = parts[2..].join("/");
                    return Ok(NugetPathInfo {
                        id: Some(id),
                        version: Some(version),
                        operation: NugetOperation::PackageContent,
                        filename: Some(filename),
                    });
                }
            }
        }

        // Direct nupkg file
        if path.ends_with(".nupkg") {
            let filename = path.rsplit('/').next().unwrap_or(path);
            let (id, version) = Self::parse_nupkg_filename(filename)?;
            return Ok(NugetPathInfo {
                id: Some(id),
                version: Some(version),
                operation: NugetOperation::PackageContent,
                filename: Some(filename.to_string()),
            });
        }

        Err(AppError::Validation(format!(
            "Invalid NuGet path: {}",
            path
        )))
    }

    /// Parse nupkg filename
    /// Format: <id>.<version>.nupkg
    fn parse_nupkg_filename(filename: &str) -> Result<(String, String)> {
        let name = filename.trim_end_matches(".nupkg");

        // Find where version starts (first segment that starts with a digit after dots)
        let parts: Vec<&str> = name.split('.').collect();
        let mut id_parts = Vec::new();
        let mut version_parts = Vec::new();
        let mut found_version = false;

        for part in parts {
            if !found_version
                && part
                    .chars()
                    .next()
                    .map(|c| c.is_ascii_digit())
                    .unwrap_or(false)
            {
                found_version = true;
            }

            if found_version {
                version_parts.push(part);
            } else {
                id_parts.push(part);
            }
        }

        if id_parts.is_empty() || version_parts.is_empty() {
            return Err(AppError::Validation(format!(
                "Invalid NuGet package filename: {}",
                filename
            )));
        }

        let id = id_parts.join(".");
        let version = version_parts.join(".");

        Ok((id, version))
    }

    /// Normalize package ID (lowercase)
    pub fn normalize_id(id: &str) -> String {
        id.to_lowercase()
    }

    /// NuGet's normalized form of a version string, lowercased (#4102): what
    /// `NuGetVersion.ToNormalizedString()` produces and the V3 flat container
    /// addresses a package by. Build metadata (`+...`) is dropped, each numeric
    /// part loses its leading zeros, a one- or two-part version is padded to
    /// three, a fourth part is kept only when it is not zero, and the release
    /// label is kept as is. So `1.0`, `1.00.0.0` and `1.0.0+abc` are all
    /// `1.0.0`, and `1.0.0.1-Beta` is `1.0.0.1-beta`.
    ///
    /// `None` for anything that is not a NuGet version (no numeric part, more
    /// than four of them, or an empty label). Callers comparing two versions
    /// fall back to plain equality then.
    pub fn normalized_version(version: &str) -> Option<String> {
        let version = version.trim();
        let version = version.split_once('+').map_or(version, |(v, _)| v);
        let (numbers, label) = match version.split_once('-') {
            Some((numbers, label)) => (numbers, Some(label)),
            None => (version, None),
        };
        let mut parts = Vec::with_capacity(4);
        for part in numbers.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            parts.push(part.parse::<u64>().ok()?);
        }
        if parts.is_empty() || parts.len() > 4 {
            return None;
        }
        parts.resize(parts.len().max(3), 0);
        if parts.len() == 4 && parts[3] == 0 {
            parts.pop();
        }
        let mut out = parts
            .iter()
            .map(u64::to_string)
            .collect::<Vec<_>>()
            .join(".");
        match label {
            Some("") => return None,
            Some(label) => {
                out.push('-');
                out.push_str(label);
            }
            None => {}
        }
        Some(out.to_ascii_lowercase())
    }

    /// Extract nuspec from nupkg file. A package whose central directory
    /// declares more entries than the shared ingest ceiling is refused before
    /// it is parsed (GHSA-3c26-mq3c-g9vc), as the push path's reader does.
    pub fn extract_nuspec(content: &[u8]) -> Result<NuSpec> {
        let cursor = std::io::Cursor::new(content);
        let mut archive = crate::util::bounded_archive::open_ingest_zip(cursor)?
            .map_err(|e| AppError::Validation(format!("Invalid nupkg file: {}", e)))?;

        for i in 0..archive.len() {
            // Matched on the central-directory name, so only the nuspec
            // entry is opened.
            let name = archive
                .name_for_index(i)
                .ok_or_else(|| AppError::Validation("Failed to read nupkg entry".to_string()))?
                .map_err(|e| {
                    AppError::Validation(format!("Failed to read nupkg entry name: {}", e))
                })?
                .into_owned();

            if name.ends_with(".nuspec") {
                let mut file = archive.by_index(i).map_err(|e| {
                    AppError::Validation(format!("Failed to read nupkg entry: {}", e))
                })?;
                // Bounded (#4102): the proxy scan gate parses UPSTREAM bytes
                // here, so a nuspec entry that inflates without limit must
                // not be read into memory whole.
                let mut content = String::new();
                file.by_ref()
                    .take(NUSPEC_MAX_BYTES + 1)
                    .read_to_string(&mut content)
                    .map_err(|e| AppError::Validation(format!("Failed to read nuspec: {}", e)))?;
                if content.len() as u64 > NUSPEC_MAX_BYTES {
                    return Err(AppError::Validation(
                        "nuspec exceeds the size limit".to_string(),
                    ));
                }

                return Self::parse_nuspec(&content);
            }
        }

        Err(AppError::Validation(
            "nuspec not found in nupkg file".to_string(),
        ))
    }

    /// Parse nuspec XML content
    ///
    /// The deserializer skips the `<?xml ...?>` declaration itself; only what
    /// may precede the first `<` (a UTF-8 byte-order mark, whitespace) is cut.
    /// This used to strip the declaration by searching a TRIMMED copy and
    /// slicing the ORIGINAL at that offset, which handed the parser
    /// `?>\r\n<package ...` for every `.nuspec` that carries a declaration,
    /// i.e. every one `nuget pack` / `dotnet pack` writes. Every real
    /// package then failed to parse: the proxy scan gate could not establish
    /// its identity (#4102) and hosted scans lost their pin (#3603).
    pub fn parse_nuspec(content: &str) -> Result<NuSpec> {
        let content = content.trim_start_matches(|c: char| c != '<');
        from_str(content).map_err(|e| AppError::Validation(format!("Invalid nuspec XML: {}", e)))
    }
}

impl Default for NugetHandler {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl FormatHandler for NugetHandler {
    fn format(&self) -> RepositoryFormat {
        RepositoryFormat::Nuget
    }

    async fn parse_metadata(&self, path: &str, content: &Bytes) -> Result<serde_json::Value> {
        let info = Self::parse_path(path)?;

        let mut metadata = serde_json::json!({
            "operation": format!("{:?}", info.operation),
        });

        if let Some(id) = &info.id {
            metadata["id"] = serde_json::Value::String(id.clone());
        }

        if let Some(version) = &info.version {
            metadata["version"] = serde_json::Value::String(version.clone());
        }

        // Extract nuspec if this is a package file
        if !content.is_empty() && matches!(info.operation, NugetOperation::PackageContent) {
            if let Some(filename) = &info.filename {
                if filename.ends_with(".nupkg") {
                    if let Ok(nuspec) = Self::extract_nuspec(content) {
                        metadata["nuspec"] = serde_json::to_value(&nuspec)?;
                    }
                }
            }
        }

        Ok(metadata)
    }

    async fn validate(&self, path: &str, content: &Bytes) -> Result<()> {
        let info = Self::parse_path(path)?;

        // Validate nupkg files
        if !content.is_empty() && matches!(info.operation, NugetOperation::PackageContent) {
            if let Some(filename) = &info.filename {
                if filename.ends_with(".nupkg") {
                    let nuspec = Self::extract_nuspec(content)?;

                    // Verify ID matches
                    if let Some(path_id) = &info.id {
                        let normalized_nuspec_id = Self::normalize_id(&nuspec.metadata.id);
                        if &normalized_nuspec_id != path_id {
                            return Err(AppError::Validation(format!(
                                "Package ID mismatch: path says '{}' but nuspec says '{}'",
                                path_id, nuspec.metadata.id
                            )));
                        }
                    }

                    // Verify version matches
                    if let Some(path_version) = &info.version {
                        if &nuspec.metadata.version != path_version {
                            return Err(AppError::Validation(format!(
                                "Version mismatch: path says '{}' but nuspec says '{}'",
                                path_version, nuspec.metadata.version
                            )));
                        }
                    }
                }
            }
        }

        Ok(())
    }

    async fn generate_index(&self) -> Result<Option<Vec<(String, Bytes)>>> {
        // NuGet v3 API uses dynamic JSON responses
        Ok(None)
    }
}

/// NuGet path info
#[derive(Debug)]
pub struct NugetPathInfo {
    pub id: Option<String>,
    pub version: Option<String>,
    pub operation: NugetOperation,
    pub filename: Option<String>,
}

/// NuGet operation type
#[derive(Debug)]
pub enum NugetOperation {
    ServiceIndex,
    PackageRegistration,
    VersionRegistration,
    PackageVersions,
    PackageContent,
}

/// NuSpec structure (from .nuspec file)
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename = "package")]
pub struct NuSpec {
    pub metadata: NuSpecMetadata,
}

/// NuSpec metadata
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NuSpecMetadata {
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub authors: Option<String>,
    #[serde(default)]
    pub owners: Option<String>,
    #[serde(default)]
    pub license_url: Option<String>,
    #[serde(default)]
    pub project_url: Option<String>,
    #[serde(default)]
    pub icon_url: Option<String>,
    #[serde(default, rename = "requireLicenseAcceptance")]
    pub require_license_acceptance: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub release_notes: Option<String>,
    #[serde(default)]
    pub copyright: Option<String>,
    #[serde(default)]
    pub language: Option<String>,
    #[serde(default)]
    pub tags: Option<String>,
    #[serde(default)]
    pub dependencies: Option<NuSpecDependencies>,
    #[serde(default)]
    pub framework_assemblies: Option<NuSpecFrameworkAssemblies>,
    #[serde(default)]
    pub repository: Option<NuSpecRepository>,
    #[serde(default)]
    pub license: Option<NuSpecLicense>,
}

/// NuSpec dependencies group
#[derive(Debug, Serialize, Deserialize)]
pub struct NuSpecDependencies {
    #[serde(default, rename = "group")]
    pub groups: Vec<NuSpecDependencyGroup>,
    #[serde(default, rename = "dependency")]
    pub dependencies: Vec<NuSpecDependency>,
}

/// NuSpec dependency group
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NuSpecDependencyGroup {
    #[serde(rename = "@targetFramework")]
    pub target_framework: Option<String>,
    #[serde(default, rename = "dependency")]
    pub dependencies: Vec<NuSpecDependency>,
}

/// NuSpec dependency
#[derive(Debug, Serialize, Deserialize)]
pub struct NuSpecDependency {
    #[serde(rename = "@id")]
    pub id: String,
    #[serde(rename = "@version")]
    pub version: Option<String>,
    #[serde(rename = "@include")]
    pub include: Option<String>,
    #[serde(rename = "@exclude")]
    pub exclude: Option<String>,
}

/// NuSpec framework assemblies
#[derive(Debug, Serialize, Deserialize)]
pub struct NuSpecFrameworkAssemblies {
    #[serde(default, rename = "frameworkAssembly")]
    pub assemblies: Vec<NuSpecFrameworkAssembly>,
}

/// NuSpec framework assembly
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NuSpecFrameworkAssembly {
    #[serde(rename = "@assemblyName")]
    pub assembly_name: String,
    #[serde(rename = "@targetFramework")]
    pub target_framework: Option<String>,
}

/// NuSpec repository
#[derive(Debug, Serialize, Deserialize)]
pub struct NuSpecRepository {
    #[serde(rename = "@type")]
    pub repo_type: Option<String>,
    #[serde(rename = "@url")]
    pub url: Option<String>,
    #[serde(rename = "@branch")]
    pub branch: Option<String>,
    #[serde(rename = "@commit")]
    pub commit: Option<String>,
}

/// NuSpec license
#[derive(Debug, Serialize, Deserialize)]
pub struct NuSpecLicense {
    #[serde(rename = "@type")]
    pub license_type: Option<String>,
    #[serde(rename = "$value")]
    pub value: Option<String>,
}

/// NuGet v3 service index
#[derive(Debug, Serialize, Deserialize)]
pub struct ServiceIndex {
    pub version: String,
    pub resources: Vec<ServiceResource>,
}

/// NuGet service resource
#[derive(Debug, Serialize, Deserialize)]
pub struct ServiceResource {
    #[serde(rename = "@id")]
    pub id: String,
    #[serde(rename = "@type")]
    pub resource_type: String,
    #[serde(default)]
    pub comment: Option<String>,
}

/// Generate NuGet v3 service index
pub fn generate_service_index(base_url: &str) -> ServiceIndex {
    ServiceIndex {
        version: "3.0.0".to_string(),
        resources: vec![
            ServiceResource {
                id: format!("{}/v3/registration/", base_url),
                resource_type: "RegistrationsBaseUrl/3.6.0".to_string(),
                comment: Some("Package registrations".to_string()),
            },
            ServiceResource {
                id: format!("{}/v3-flatcontainer/", base_url),
                resource_type: "PackageBaseAddress/3.0.0".to_string(),
                comment: Some("Package content".to_string()),
            },
            ServiceResource {
                id: format!("{}/api/v2/package", base_url),
                resource_type: "PackagePublish/2.0.0".to_string(),
                comment: Some("Package publish endpoint".to_string()),
            },
            ServiceResource {
                id: format!("{}/query", base_url),
                resource_type: "SearchQueryService/3.5.0".to_string(),
                comment: Some("Search service".to_string()),
            },
        ],
    }
}

/// Package registration response
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageRegistration {
    pub count: i32,
    pub items: Vec<RegistrationPage>,
}

/// Registration page
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationPage {
    pub count: i32,
    pub items: Vec<RegistrationLeaf>,
    pub lower: String,
    pub upper: String,
}

/// Registration leaf
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistrationLeaf {
    pub catalog_entry: CatalogEntry,
    pub package_content: String,
    pub registration: String,
}

/// Catalog entry
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CatalogEntry {
    pub id: String,
    pub version: String,
    #[serde(default)]
    pub authors: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub license_url: Option<String>,
    #[serde(default)]
    pub project_url: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    // ---- NugetHandler::new / Default ----

    #[test]
    fn test_new_and_default() {
        let _h1 = NugetHandler::new();
        let _h2 = NugetHandler;
    }

    // ---- normalize_id ----

    #[test]
    fn test_normalize_id() {
        assert_eq!(
            NugetHandler::normalize_id("Newtonsoft.Json"),
            "newtonsoft.json"
        );
        assert_eq!(NugetHandler::normalize_id("MyPackage"), "mypackage");
    }

    #[test]
    fn test_normalize_id_already_lower() {
        assert_eq!(NugetHandler::normalize_id("mypackage"), "mypackage");
    }

    #[test]
    fn test_normalize_id_empty() {
        assert_eq!(NugetHandler::normalize_id(""), "");
    }

    // ---- parse_nuspec: XML declaration, BOM, CRLF (#4102) ----

    #[test]
    fn test_parse_nuspec_with_declaration_bom_and_crlf() {
        let body = "<package><metadata><id>Widget</id><version>1.0.0</version>\
                    <authors>a</authors><description>d</description></metadata></package>";
        let declared = format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n{body}");
        for (what, xml) in [
            ("no declaration", body.to_string()),
            ("declaration + CRLF", declared.clone()),
            ("BOM + declaration + CRLF", format!("\u{feff}{declared}")),
            ("BOM, no declaration", format!("\u{feff}{body}")),
            ("leading whitespace", format!("\r\n  {declared}")),
        ] {
            let spec = NugetHandler::parse_nuspec(&xml).unwrap_or_else(|e| panic!("{what}: {e}"));
            assert_eq!(spec.metadata.id, "Widget", "{what}");
            assert_eq!(spec.metadata.version, "1.0.0", "{what}");
        }
    }

    /// The real Newtonsoft.Json 12.0.1 manifest, as nuget.org serves it, read
    /// from a `.nupkg` the way the scan gate and the hosted pin read it.
    #[test]
    fn test_extract_nuspec_reads_a_real_world_manifest() {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file(
            "Newtonsoft.Json.nuspec",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(real_world_nuspec().as_bytes()).unwrap();
        let bytes = zip.finish().unwrap().into_inner();
        let spec = NugetHandler::extract_nuspec(&bytes).expect("a real nuspec parses");
        assert_eq!(spec.metadata.id, "Newtonsoft.Json");
        assert_eq!(spec.metadata.version, "12.0.1");
        let groups = &spec.metadata.dependencies.as_ref().unwrap().groups;
        assert_eq!(groups.len(), 9);
    }

    // ---- normalized_version (#4102) ----

    #[test]
    fn test_normalized_version() {
        for (raw, normalized) in [
            ("1.0.0", "1.0.0"),
            ("1.0", "1.0.0"),
            ("1", "1.0.0"),
            ("1.00.0.0", "1.0.0"),
            ("01.2.3", "1.2.3"),
            ("1.2.3.4", "1.2.3.4"),
            ("1.2.3.0", "1.2.3"),
            ("1.0.0+abc", "1.0.0"),
            ("1.0.0-Beta.1+sha.5", "1.0.0-beta.1"),
            ("1.0-RC-2", "1.0.0-rc-2"),
            (" 12.0.1 ", "12.0.1"),
        ] {
            assert_eq!(
                NugetHandler::normalized_version(raw).as_deref(),
                Some(normalized),
                "{raw}"
            );
        }
        for invalid in [
            "",
            "abc",
            "1.x",
            "1.2.3.4.5",
            "1..2",
            "1.0-",
            "-beta",
            "+meta",
        ] {
            assert_eq!(NugetHandler::normalized_version(invalid), None, "{invalid}");
        }
    }

    #[test]
    fn test_extract_nuspec_refuses_an_oversized_manifest() {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file("big.nuspec", zip::write::SimpleFileOptions::default())
            .unwrap();
        let filler = vec![b' '; (NUSPEC_MAX_BYTES + 1) as usize];
        zip.write_all(&filler).unwrap();
        let bytes = zip.finish().unwrap().into_inner();
        let err = NugetHandler::extract_nuspec(&bytes).unwrap_err();
        assert!(err.to_string().contains("size limit"), "{err}");
    }

    // ---- parse_nupkg_filename ----

    #[test]
    fn test_parse_nupkg_filename() {
        let (id, version) =
            NugetHandler::parse_nupkg_filename("Newtonsoft.Json.13.0.1.nupkg").unwrap();
        assert_eq!(id, "Newtonsoft.Json");
        assert_eq!(version, "13.0.1");
    }

    #[test]
    fn test_parse_nupkg_filename_simple() {
        let (id, version) = NugetHandler::parse_nupkg_filename("MyPackage.1.0.0.nupkg").unwrap();
        assert_eq!(id, "MyPackage");
        assert_eq!(version, "1.0.0");
    }

    #[test]
    fn test_parse_nupkg_filename_complex_id() {
        let (id, version) = NugetHandler::parse_nupkg_filename(
            "Microsoft.Extensions.DependencyInjection.8.0.0.nupkg",
        )
        .unwrap();
        assert_eq!(id, "Microsoft.Extensions.DependencyInjection");
        assert_eq!(version, "8.0.0");
    }

    #[test]
    fn test_parse_nupkg_filename_prerelease() {
        let (id, version) =
            NugetHandler::parse_nupkg_filename("MyPackage.1.0.0-beta.1.nupkg").unwrap();
        assert_eq!(id, "MyPackage");
        // "1" starts with a digit so the version begins at "1.0.0-beta.1"
        assert_eq!(version, "1.0.0-beta.1");
    }

    #[test]
    fn test_parse_nupkg_filename_no_version() {
        // All parts are alpha - no part starts with a digit
        let result = NugetHandler::parse_nupkg_filename("AllAlpha.Parts.nupkg");
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_nupkg_filename_no_id() {
        // Starts with digit immediately, so id_parts is empty
        let result = NugetHandler::parse_nupkg_filename("1.0.0.nupkg");
        assert!(result.is_err());
    }

    // ---- parse_path: service index ----

    #[test]
    fn test_parse_path_service_index() {
        let info = NugetHandler::parse_path("v3/index.json").unwrap();
        assert!(matches!(info.operation, NugetOperation::ServiceIndex));
        assert!(info.id.is_none());
        assert!(info.version.is_none());
        assert!(info.filename.is_none());
    }

    #[test]
    fn test_parse_path_service_index_short() {
        let info = NugetHandler::parse_path("index.json").unwrap();
        assert!(matches!(info.operation, NugetOperation::ServiceIndex));
    }

    #[test]
    fn test_parse_path_service_index_leading_slash() {
        let info = NugetHandler::parse_path("/v3/index.json").unwrap();
        assert!(matches!(info.operation, NugetOperation::ServiceIndex));
    }

    // ---- parse_path: registration ----

    #[test]
    fn test_parse_path_registration() {
        let info = NugetHandler::parse_path("v3/registration/newtonsoft.json/index.json").unwrap();
        assert!(matches!(
            info.operation,
            NugetOperation::PackageRegistration
        ));
        assert_eq!(info.id, Some("newtonsoft.json".to_string()));
        assert!(info.version.is_none());
    }

    #[test]
    fn test_parse_path_registration_without_v3_prefix() {
        let info = NugetHandler::parse_path("registration/newtonsoft.json/index.json").unwrap();
        assert!(matches!(
            info.operation,
            NugetOperation::PackageRegistration
        ));
        assert_eq!(info.id, Some("newtonsoft.json".to_string()));
    }

    #[test]
    fn test_parse_path_version_registration() {
        let info = NugetHandler::parse_path("v3/registration/newtonsoft.json/13.0.1.json").unwrap();
        assert!(matches!(
            info.operation,
            NugetOperation::VersionRegistration
        ));
        assert_eq!(info.id, Some("newtonsoft.json".to_string()));
        assert_eq!(info.version, Some("13.0.1".to_string()));
    }

    #[test]
    fn test_parse_path_version_registration_without_v3() {
        let info = NugetHandler::parse_path("registration/mypackage/2.0.0.json").unwrap();
        assert!(matches!(
            info.operation,
            NugetOperation::VersionRegistration
        ));
        assert_eq!(info.id, Some("mypackage".to_string()));
        assert_eq!(info.version, Some("2.0.0".to_string()));
    }

    // ---- parse_path: flatcontainer ----

    #[test]
    fn test_parse_path_flatcontainer() {
        let info =
            NugetHandler::parse_path("v3-flatcontainer/mypackage/1.0.0/mypackage.1.0.0.nupkg")
                .unwrap();
        assert!(matches!(info.operation, NugetOperation::PackageContent));
        assert_eq!(info.id, Some("mypackage".to_string()));
        assert_eq!(info.version, Some("1.0.0".to_string()));
        assert_eq!(info.filename, Some("mypackage.1.0.0.nupkg".to_string()));
    }

    #[test]
    fn test_parse_path_flatcontainer_v3_prefix() {
        let info =
            NugetHandler::parse_path("v3/flatcontainer/mypackage/1.0.0/mypackage.1.0.0.nupkg")
                .unwrap();
        assert!(matches!(info.operation, NugetOperation::PackageContent));
        assert_eq!(info.id, Some("mypackage".to_string()));
    }

    #[test]
    fn test_parse_path_flatcontainer_no_prefix() {
        let info = NugetHandler::parse_path("flatcontainer/mypackage/1.0.0/mypackage.1.0.0.nupkg")
            .unwrap();
        assert!(matches!(info.operation, NugetOperation::PackageContent));
    }

    #[test]
    fn test_parse_path_flatcontainer_index() {
        let info = NugetHandler::parse_path("v3/flatcontainer/mypackage/index.json").unwrap();
        assert!(matches!(info.operation, NugetOperation::PackageVersions));
        assert_eq!(info.id, Some("mypackage".to_string()));
        assert!(info.version.is_none());
    }

    #[test]
    fn test_parse_path_flatcontainer_v3_dash_index() {
        let info = NugetHandler::parse_path("v3-flatcontainer/mypackage/index.json").unwrap();
        assert!(matches!(info.operation, NugetOperation::PackageVersions));
        assert_eq!(info.id, Some("mypackage".to_string()));
    }

    // ---- parse_path: direct .nupkg ----

    #[test]
    fn test_parse_path_direct_nupkg() {
        let info = NugetHandler::parse_path("MyPackage.1.0.0.nupkg").unwrap();
        assert!(matches!(info.operation, NugetOperation::PackageContent));
        assert_eq!(info.id, Some("MyPackage".to_string()));
        assert_eq!(info.version, Some("1.0.0".to_string()));
        assert_eq!(info.filename, Some("MyPackage.1.0.0.nupkg".to_string()));
    }

    #[test]
    fn test_parse_path_direct_nupkg_in_subdir() {
        let info = NugetHandler::parse_path("some/path/Newtonsoft.Json.13.0.1.nupkg").unwrap();
        assert!(matches!(info.operation, NugetOperation::PackageContent));
        assert_eq!(info.id, Some("Newtonsoft.Json".to_string()));
        assert_eq!(info.version, Some("13.0.1".to_string()));
    }

    // ---- parse_path: invalid ----

    #[test]
    fn test_parse_path_invalid() {
        assert!(NugetHandler::parse_path("random/path/file.txt").is_err());
    }

    #[test]
    fn test_parse_path_empty() {
        assert!(NugetHandler::parse_path("").is_err());
    }

    #[test]
    fn test_parse_path_registration_too_few_parts() {
        // registration/<id> with no second part
        // This falls through because parts.len() < 2
        assert!(NugetHandler::parse_path("v3/registration/").is_err());
    }

    // ---- extract_nuspec: error cases ----

    #[test]
    fn test_extract_nuspec_invalid_bytes() {
        let result = NugetHandler::extract_nuspec(b"not a zip");
        assert!(result.is_err());
    }

    #[test]
    fn test_extract_nuspec_empty() {
        let result = NugetHandler::extract_nuspec(b"");
        assert!(result.is_err());
    }

    // ---- generate_service_index ----

    #[test]
    fn test_generate_service_index() {
        let index = generate_service_index("https://nuget.example.com");
        assert_eq!(index.version, "3.0.0");
        assert_eq!(index.resources.len(), 4);

        let reg = &index.resources[0];
        assert_eq!(reg.id, "https://nuget.example.com/v3/registration/");
        assert_eq!(reg.resource_type, "RegistrationsBaseUrl/3.6.0");
        assert!(reg.comment.is_some());

        let flat = &index.resources[1];
        assert_eq!(flat.id, "https://nuget.example.com/v3-flatcontainer/");
        assert_eq!(flat.resource_type, "PackageBaseAddress/3.0.0");

        let publish = &index.resources[2];
        assert_eq!(publish.id, "https://nuget.example.com/api/v2/package");
        assert_eq!(publish.resource_type, "PackagePublish/2.0.0");

        let search = &index.resources[3];
        assert_eq!(search.id, "https://nuget.example.com/query");
        assert_eq!(search.resource_type, "SearchQueryService/3.5.0");
    }

    // ---- ServiceIndex serde roundtrip ----

    #[test]
    fn test_service_index_roundtrip() {
        let index = generate_service_index("https://example.com");
        let json = serde_json::to_string(&index).unwrap();
        let parsed: ServiceIndex = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.version, "3.0.0");
        assert_eq!(parsed.resources.len(), 4);
    }

    // ---- CatalogEntry serde ----

    #[test]
    fn test_catalog_entry_deserialize() {
        let json = r#"{
            "id": "MyPackage",
            "version": "1.0.0",
            "authors": "Author",
            "description": "Desc",
            "licenseUrl": "https://license.example.com",
            "projectUrl": "https://project.example.com",
            "tags": ["tag1", "tag2"]
        }"#;
        let entry: CatalogEntry = serde_json::from_str(json).unwrap();
        assert_eq!(entry.id, "MyPackage");
        assert_eq!(entry.version, "1.0.0");
        assert_eq!(entry.authors, Some("Author".to_string()));
        assert_eq!(entry.description, Some("Desc".to_string()));
        assert_eq!(
            entry.tags,
            Some(vec!["tag1".to_string(), "tag2".to_string()])
        );
    }

    #[test]
    fn test_catalog_entry_minimal() {
        let json = r#"{"id": "pkg", "version": "1.0.0"}"#;
        let entry: CatalogEntry = serde_json::from_str(json).unwrap();
        assert_eq!(entry.id, "pkg");
        assert!(entry.authors.is_none());
        assert!(entry.description.is_none());
        assert!(entry.tags.is_none());
    }

    // ---- PackageRegistration / RegistrationPage / RegistrationLeaf serde ----

    #[test]
    fn test_registration_types_roundtrip() {
        let leaf = RegistrationLeaf {
            catalog_entry: CatalogEntry {
                id: "pkg".to_string(),
                version: "1.0.0".to_string(),
                authors: None,
                description: None,
                license_url: None,
                project_url: None,
                tags: None,
            },
            package_content: "https://example.com/pkg.1.0.0.nupkg".to_string(),
            registration: "https://example.com/reg/pkg/1.0.0.json".to_string(),
        };
        let page = RegistrationPage {
            count: 1,
            items: vec![leaf],
            lower: "1.0.0".to_string(),
            upper: "1.0.0".to_string(),
        };
        let reg = PackageRegistration {
            count: 1,
            items: vec![page],
        };
        let json = serde_json::to_string(&reg).unwrap();
        let parsed: PackageRegistration = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.count, 1);
        assert_eq!(parsed.items.len(), 1);
        assert_eq!(parsed.items[0].items[0].catalog_entry.id, "pkg");
    }

    // ---- parse_path: uppercase ID normalization ----

    #[test]
    fn test_parse_path_registration_normalizes_id() {
        let info = NugetHandler::parse_path("v3/registration/Newtonsoft.Json/index.json").unwrap();
        // normalize_id lowercases
        assert_eq!(info.id, Some("newtonsoft.json".to_string()));
    }

    #[test]
    fn test_parse_path_flatcontainer_normalizes_id() {
        let info = NugetHandler::parse_path(
            "v3/flatcontainer/Newtonsoft.Json/13.0.1/Newtonsoft.Json.13.0.1.nupkg",
        )
        .unwrap();
        assert_eq!(info.id, Some("newtonsoft.json".to_string()));
    }

    // ---- NuSpecLicense / NuSpecRepository serde ----

    #[test]
    fn test_nuspec_license_deserialize() {
        let json = r#"{"@type": "expression", "$value": "MIT"}"#;
        let lic: NuSpecLicense = serde_json::from_str(json).unwrap();
        assert_eq!(lic.license_type, Some("expression".to_string()));
        assert_eq!(lic.value, Some("MIT".to_string()));
    }

    #[test]
    fn test_nuspec_repository_deserialize() {
        let json = r#"{"@type": "git", "@url": "https://github.com/user/repo", "@branch": "main", "@commit": "abc123"}"#;
        let repo: NuSpecRepository = serde_json::from_str(json).unwrap();
        assert_eq!(repo.repo_type, Some("git".to_string()));
        assert_eq!(repo.url, Some("https://github.com/user/repo".to_string()));
        assert_eq!(repo.branch, Some("main".to_string()));
        assert_eq!(repo.commit, Some("abc123".to_string()));
    }
}

/// GHSA-3c26-mq3c-g9vc: the nuspec reader that `validate`, `parse_metadata`
/// and the proxy scan gate share opens the package behind the entry ceiling.
#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod zip_entry_cap_tests {
    use super::*;
    use std::io::Write;

    fn nupkg_with_entries(filler: u64) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for i in 0..filler {
            zip.start_file(format!("content/f{i:05}"), opts).unwrap();
        }
        zip.start_file("Demo.nuspec", opts).unwrap();
        zip.write_all(
            br#"<?xml version="1.0"?><package><metadata><id>Demo</id><version>1.0.0</version><authors>a</authors><description>d</description></metadata></package>"#,
        )
        .unwrap();
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn nuspec_is_not_read_from_a_package_over_the_entry_ceiling() {
        let cap = crate::util::bounded_archive::max_ingest_archive_entries();
        let within = nupkg_with_entries(cap - 1);
        let spec = NugetHandler::extract_nuspec(&within).expect("at the ceiling it parses");
        assert_eq!(spec.metadata.id, "Demo");

        let over = nupkg_with_entries(cap);
        let err = NugetHandler::extract_nuspec(&over).expect_err("one past the ceiling");
        println!("extract_nuspec({} entries) -> {err}", cap + 1);
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("too many entries")),
            "{err}"
        );
    }
}
