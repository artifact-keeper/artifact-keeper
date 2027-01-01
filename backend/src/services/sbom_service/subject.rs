//! The document subject comes from the requested artifact, never from the
//! position of a package in a scanner's (possibly empty) inventory.

use super::{declared_license, DependencyInfo};
use crate::error::{AppError, Result};
use crate::models::repository::RepositoryFormat;
use crate::models::sbom::SbomFormat;
use crate::services::scanner_service::{
    format_to_purl_type, ComponentEcosystem, ExpectedComponent,
};
use serde_json::Value;
use sqlx::PgPool;
use urlencoding::encode;
use uuid::Uuid;

#[derive(sqlx::FromRow)]
pub(crate) struct ArtifactIdentity {
    format: RepositoryFormat,
    name: String,
    version: Option<String>,
    path: String,
    checksum_sha256: String,
    metadata: Option<Value>,
}

pub(super) struct Subject {
    pub package: DependencyInfo,
    /// Reuse this package in SPDX instead of describing it twice. A subject
    /// absent from the inventory is never counted as a scanner observation.
    pub inventory_index: Option<usize>,
}

/// Snapshot before reading inventory. A path can be overwritten in place,
/// including A -> B -> A while the different evidence queries run.
#[derive(sqlx::FromRow)]
pub(crate) struct ArtifactRevision {
    pub(crate) artifact_id: Uuid,
    pub(super) repository_id: Uuid,
    pub(super) row_version: String,
    #[sqlx(flatten)]
    pub(super) identity: ArtifactIdentity,
}

impl ArtifactRevision {
    pub(crate) async fn load(db: &PgPool, artifact_id: Uuid, repository_id: Uuid) -> Result<Self> {
        sqlx::query_as(
            "SELECT a.id AS artifact_id, a.repository_id, a.xmin::text AS row_version,
                    r.format, a.name, a.version, a.path, a.checksum_sha256, am.metadata
             FROM artifacts a JOIN repositories r ON r.id = a.repository_id
             LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
             WHERE a.id = $1 AND a.repository_id = $2 AND NOT a.is_deleted",
        )
        .bind(artifact_id)
        .bind(repository_id)
        .fetch_optional(db)
        .await?
        .ok_or_else(|| AppError::NotFound("Artifact not found".into()))
    }

    // Use the same manifest for the subject, dependencies and conda
    // identity even if a concurrent writer changes it and changes it back.
    pub(crate) fn metadata(&self) -> Option<&Value> {
        self.identity.metadata.as_ref()
    }

    pub(crate) fn format(&self) -> &'static str {
        self.identity.format.as_key()
    }

    pub(crate) fn declared_dependencies(&self) -> (Vec<DependencyInfo>, bool) {
        crate::services::declared_dependencies::declared_deps_from_manifest(
            self.format(),
            self.metadata().unwrap_or(&Value::Null),
        )
    }

    pub(crate) fn fill_conda_purls(&self, deps: &mut [DependencyInfo]) {
        crate::services::scanner_service::fill_conda_dependency_purls(
            self.format(),
            &self.identity.name,
            self.identity.version.as_deref(),
            self.metadata(),
            deps,
        );
    }

    pub(crate) fn matches_digest(&self, digest: &str) -> bool {
        self.identity
            .checksum_sha256
            .trim()
            .eq_ignore_ascii_case(digest.trim())
    }

    /// Older subject-less documents cannot be associated with the current
    /// bytes safely. Only inspect the explicitly described package, never a
    /// dependency that happens to carry a matching checksum.
    pub(super) fn check_source<'a>(
        &self,
        format: SbomFormat,
        doc: &'a Value,
    ) -> Result<Option<&'a str>> {
        let (root, version_key, digest, completeness) = match format {
            SbomFormat::CycloneDX => {
                let meta = &doc["metadata"];
                let root = &meta["component"];
                let digest = root["hashes"]
                    .as_array()
                    .and_then(|hashes| hashes.iter().find(|h| h["alg"] == "SHA-256"))
                    .and_then(|h| h["content"].as_str());
                let completeness = meta["properties"]
                    .as_array()
                    .and_then(|props| {
                        props
                            .iter()
                            .find(|p| p["name"] == "artifact-keeper:scan-completeness")
                    })
                    .and_then(|p| p["value"].as_str());
                (root, "version", digest, completeness)
            }
            SbomFormat::SPDX => {
                let described = doc["relationships"]
                    .as_array()
                    .and_then(|rels| {
                        rels.iter().find(|r| {
                            r["spdxElementId"] == "SPDXRef-DOCUMENT"
                                && r["relationshipType"] == "DESCRIBES"
                        })
                    })
                    .and_then(|r| r["relatedSpdxElement"].as_str());
                let root = described
                    .and_then(|id| {
                        doc["packages"]
                            .as_array()?
                            .iter()
                            .find(|p| p["SPDXID"] == id)
                    })
                    .unwrap_or(&Value::Null);
                let digest = root["checksums"]
                    .as_array()
                    .and_then(|hashes| hashes.iter().find(|h| h["algorithm"] == "SHA256"))
                    .and_then(|h| h["checksumValue"].as_str());
                let completeness = doc["creationInfo"]["comment"]
                    .as_str()
                    .and_then(|c| c.strip_prefix("artifact-keeper scan-completeness: "));
                (root, "versionInfo", digest, completeness)
            }
        };
        if !digest.is_some_and(|sha| self.matches_digest(sha))
            || root["name"] != self.identity.name
            || root[version_key].as_str() != self.identity.version.as_deref()
        {
            return Err(AppError::Conflict("SBOM does not identify this artifact revision. Regenerate the source SBOM before conversion.".into()));
        }
        Ok(completeness)
    }
}

impl ArtifactIdentity {
    /// Cached objects have no artifact row. Use the repository-scoped path
    /// and digest that authorized the inventory lookup, even for flat scans.
    pub(crate) fn cached(format: &RepositoryFormat, path: &str, digest: String) -> Self {
        let filename = path.rsplit('/').next().unwrap_or(path);
        let handler = format.handler_key();
        let mut parsed =
            crate::services::artifact_metadata::parse_name_and_version(handler, filename, path);
        let coords = match handler {
            "cargo" => crate::formats::cargo::CargoHandler::parse_path(path)
                .ok()
                .and_then(|c| c.name.zip(c.version)),
            "rubygems" => crate::formats::rubygems::coordinates_from_gem_filename(filename),
            _ => None,
        };
        if let Some((name, version)) = coords {
            parsed.name = name;
            parsed.version = Some(version);
        }
        Self {
            format: format.clone(),
            name: parsed.name,
            version: parsed.version,
            path: path.to_owned(),
            checksum_sha256: digest,
            metadata: None,
        }
    }

    fn purl(&self) -> String {
        let handler = self.format.handler_key();
        if matches!(handler, "conda" | "conda_native") {
            if let Some(purl) = self
                .metadata
                .as_ref()
                .and_then(crate::services::conda_identity::artifact_purl_from_metadata)
            {
                return purl;
            }
        }
        let kind = match handler {
            "conda_native" => "conda",
            _ => format_to_purl_type(handler),
        };
        let name = match handler {
            "maven" => crate::formats::maven::MavenHandler::parse_coordinates(&self.path)
                .ok()
                .map(|c| format!("{}/{}", encode(&c.group_id), encode(&c.artifact_id)))
                .unwrap_or_else(|| encode(&self.name).into_owned()),
            "pypi" => encode(&ExpectedComponent::normalize_name(
                ComponentEcosystem::Python,
                &self.name,
            ))
            .into_owned(),
            _ => self
                .name
                .split('/')
                .map(encode)
                .collect::<Vec<_>>()
                .join("/"),
        };
        let mut purl = format!("pkg:{kind}/{name}");
        if let Some(version) = self.version.as_deref().filter(|v| !v.is_empty()) {
            purl.push('@');
            purl.push_str(&encode(version));
        }
        purl
    }

    pub(super) fn subject(&self, inventory: &[DependencyInfo]) -> Subject {
        let purl = self.purl();
        let handler = self.format.handler_key();
        let pin = self
            .version
            .as_deref()
            .filter(|v| !v.is_empty())
            .and_then(|v| {
                declared_license::ecosystem(handler)
                    .map(|eco| ExpectedComponent::new(eco, &self.name, v))
            });
        let inventory_index = inventory.iter().position(|dep| {
            if dep
                .sha256
                .as_ref()
                .is_some_and(|sha| sha != &self.checksum_sha256)
            {
                return false;
            }
            if let Some(pin) = &pin {
                return declared_license::matches_pin(
                    pin,
                    &dep.name,
                    dep.version.as_deref(),
                    dep.purl.as_deref(),
                );
            }
            self.version.as_ref().is_some_and(|v| !v.is_empty())
                && self.version == dep.version
                && dep.purl.as_deref().map_or_else(
                    || self.name == dep.name,
                    |p| p == purl || p.split('?').next() == Some(purl.as_str()),
                )
        });
        let matched = inventory_index.map(|i| &inventory[i]);
        let package = DependencyInfo {
            name: self.name.clone(),
            version: self.version.clone(),
            // Preserve any scanner qualifiers such as Maven's type.
            purl: matched.and_then(|d| d.purl.clone()).or(Some(purl)),
            sha256: Some(self.checksum_sha256.clone()),
            license: matched.and_then(|d| d.license.clone()).or_else(|| {
                pin.as_ref()?;
                declared_license::stored(handler, self.metadata.as_ref()?)
            }),
            cpe: matched.and_then(|d| d.cpe.clone()),
        };
        Subject {
            package,
            inventory_index,
        }
    }
}
