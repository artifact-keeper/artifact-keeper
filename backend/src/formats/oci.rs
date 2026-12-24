//! Docker/OCI format handler (Registry API v2).
//!
//! Implements OCI Distribution Specification for container images.

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::error::{AppError, Result};
use crate::formats::FormatHandler;
use crate::models::repository::RepositoryFormat;

/// Final registry error attached to a response. Keep label values bounded
/// even when a caller supplies a new or upstream-specific code.
#[derive(Clone, Copy, Debug)]
pub(crate) struct OciErrorCode(&'static str);

impl OciErrorCode {
    pub(crate) fn new(code: &str) -> Self {
        const KNOWN: &[&str] = &[
            "BLOB_UNKNOWN",
            "BLOB_UPLOAD_INVALID",
            "BLOB_UPLOAD_UNKNOWN",
            "DENIED",
            "DIGEST_INVALID",
            "INSUFFICIENT_STORAGE",
            "INTERNAL_ERROR",
            "MANIFEST_INVALID",
            "MANIFEST_UNKNOWN",
            "NAME_INVALID",
            "NAME_UNKNOWN",
            "PAGINATION_NUMBER_INVALID",
            "SIZE_INVALID",
            "TAG_INVALID",
            "TOOMANYREQUESTS",
            "UNAUTHORIZED",
            "UNAVAILABLE",
            "UNKNOWN",
            "UNSUPPORTED",
            crate::services::upstream_limits::OBJECT_TOO_LARGE_CODE,
            crate::storage::verify::STORED_OBJECT_INTEGRITY_CODE,
        ];
        Self(
            KNOWN
                .iter()
                .copied()
                .find(|&known| known == code)
                .unwrap_or("OTHER"),
        )
    }

    pub(crate) fn label(self) -> &'static str {
        self.0
    }
}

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
