//! Docker/OCI content for artifact promotion (#4578).
//!
//! An OCI manifest's `artifacts` row (`v2/<image>/manifests/<reference>`)
//! points at one object: the manifest itself, stored at
//! `oci-manifests/<digest>`. The registry does not serve pulls from that row.
//! It resolves a pull through `oci_tags`, the manifest reference tables and
//! `oci_blobs`, and reads the child manifests and the config and layer blobs
//! from their own objects. A promotion that copies only the row and the one
//! object leaves a tag the target repository cannot serve (`MANIFEST_UNKNOWN`).
//!
//! [`prepare`] walks the promoted manifest in the SOURCE repository (an image
//! index, its child manifests, and every config and layer blob they reference)
//! and copies the objects into the target storage. [`PreparedOciImage::register_in_tx`]
//! then records the image for the TARGET repository with the same helper a
//! manifest push uses ([`persist_tag_and_refs_in_tx`]), inside the caller's
//! transaction, so the promoted `artifacts` row and the rows that make it
//! pullable commit together or not at all.

use std::collections::{HashMap, HashSet, VecDeque};

use bytes::Bytes;
use sqlx::PgPool;
use uuid::Uuid;

use crate::api::handlers::oci_digest::compute_sha256;
use crate::api::handlers::oci_v2::{
    classify_manifest, extract_blob_refs, extract_child_digests, index_child_artifact_size_sum,
    manifest_storage_key, manifest_total_size, oci_reference_is_tag, persist_tag_and_refs_in_tx,
    resolve_manifest_content_type, upsert_manifest_artifact, ManifestClass,
};
use crate::error::{AppError, Result};
use crate::storage::StorageBackend;

/// Upper bound on the manifests walked for one promoted reference. A real
/// multi-platform index has a handful of children; the cap only stops a
/// pathological source from turning one promotion into an unbounded walk.
const MAX_PROMOTED_MANIFESTS: usize = 1024;

/// Split an OCI manifest artifact path `v2/<image>/manifests/<reference>`
/// into `(image, reference)`. The image name may itself contain `/`.
/// Returns `None` for any other path, which is how non-OCI artifacts opt out.
pub(crate) fn parse_manifest_artifact_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("v2/")?;
    let (image, reference) = rest.rsplit_once("/manifests/")?;
    if image.is_empty() || reference.is_empty() || reference.contains('/') {
        return None;
    }
    Some((image, reference))
}

/// One manifest of the promoted image, read from the source repository.
struct WalkedManifest {
    digest: String,
    content_type: String,
    class: ManifestClass,
    body: Bytes,
    /// `size_bytes` and `origin` of the source repository's `artifacts` row
    /// for this manifest, when it has one. Only used for child manifests: the
    /// root's row is the promoted artifact the caller inserts itself.
    source_row: Option<(i64, Option<serde_json::Value>)>,
}

/// One `oci_blobs` row of the source repository.
struct BlobRow {
    digest: String,
    size_bytes: i64,
    storage_key: String,
}

/// A promoted OCI reference whose objects are already in the target storage
/// and whose rows are ready to be recorded for the target repository.
pub(crate) struct PreparedOciImage {
    image: String,
    reference: String,
    /// Root manifest first, then its children in walk order.
    manifests: Vec<WalkedManifest>,
    blobs: Vec<BlobRow>,
}

/// Walk the OCI image behind `artifact_path` in `source_repo_id` and copy every
/// manifest and blob object it needs into `target`.
///
/// Returns `Ok(None)` when the artifact is not an OCI manifest of the source
/// repository (its path is not a manifest path, or no `oci_tags` row resolves
/// it), so callers can run this for every promoted artifact. Fails when the
/// source image is incomplete (a referenced manifest or blob is missing), so
/// a promotion never reports success for an image the target cannot serve.
pub(crate) async fn prepare(
    db: &PgPool,
    source: &dyn StorageBackend,
    target: &dyn StorageBackend,
    target_repo: &crate::models::repository::Repository,
    source_repo_id: Uuid,
    artifact_path: &str,
) -> Result<Option<PreparedOciImage>> {
    let Some((image, reference)) = parse_manifest_artifact_path(artifact_path) else {
        return Ok(None);
    };
    let root: Option<(String, String)> = sqlx::query_as(
        "SELECT manifest_digest, manifest_content_type FROM oci_tags \
         WHERE repository_id = $1 AND name = $2 AND tag = $3",
    )
    .bind(source_repo_id)
    .bind(image)
    .bind(reference)
    .fetch_optional(db)
    .await?;
    let Some((root_digest, root_content_type)) = root else {
        return Ok(None);
    };

    let mut manifests = Vec::new();
    let mut blob_digests: Vec<String> = Vec::new();
    let mut seen_blobs = HashSet::new();
    let mut visited = HashSet::new();
    let mut queue = VecDeque::from([(root_digest.clone(), Some(root_content_type))]);

    while let Some((digest, stored_type)) = queue.pop_front() {
        if !visited.insert(digest.clone()) {
            continue;
        }
        if visited.len() > MAX_PROMOTED_MANIFESTS {
            return Err(AppError::Validation(format!(
                "OCI image {image}:{reference} references more than \
                 {MAX_PROMOTED_MANIFESTS} manifests"
            )));
        }
        let key = manifest_storage_key(&digest);
        let body = source.get(&key).await.map_err(|e| {
            AppError::Internal(format!(
                "Failed to read manifest {digest} of {image}:{reference}: {e}"
            ))
        })?;
        if compute_sha256(&body) != digest {
            return Err(AppError::Internal(format!(
                "Stored manifest {digest} of {image}:{reference} does not match its digest"
            )));
        }
        let class = classify_manifest(&body);
        match class {
            ManifestClass::Index => {
                for child in extract_child_digests(&body) {
                    queue.push_back((child, None));
                }
            }
            ManifestClass::Image => {
                for blob in extract_blob_refs(&body) {
                    if seen_blobs.insert(blob.digest.clone()) {
                        blob_digests.push(blob.digest);
                    }
                }
            }
            ManifestClass::Malformed => {
                return Err(AppError::Internal(format!(
                    "Stored manifest {digest} of {image}:{reference} is not a valid manifest"
                )));
            }
        }
        let stored_type = match stored_type {
            Some(t) => Some(t),
            None => {
                sqlx::query_scalar(
                    "SELECT manifest_content_type FROM oci_tags \
                 WHERE repository_id = $1 AND manifest_digest = $2 LIMIT 1",
                )
                .bind(source_repo_id)
                .bind(&digest)
                .fetch_optional(db)
                .await?
            }
        };
        let content_type = resolve_manifest_content_type(stored_type.as_deref(), &body);
        let source_row: Option<(i64, Option<serde_json::Value>)> = sqlx::query_as(
            "SELECT size_bytes, origin FROM artifacts \
             WHERE repository_id = $1 AND path = $2 AND is_deleted = false",
        )
        .bind(source_repo_id)
        .bind(format!("v2/{image}/manifests/{digest}"))
        .fetch_optional(db)
        .await?;

        manifests.push(WalkedManifest {
            digest,
            content_type,
            class,
            body,
            source_row,
        });
    }

    // A hold on any alias (tag or digest path) of any manifest the copy
    // carries holds the image: the root under another tag, or a child an
    // index names, would otherwise reach the target with no hold (#5457).
    // Checked before the first object is written.
    let digests: Vec<&str> = manifests.iter().map(|m| m.digest.as_str()).collect();
    let aliases = crate::services::oci_manifests::alias_rows(db, source_repo_id, &digests).await?;
    let gate: Vec<_> = aliases
        .iter()
        .map(crate::services::oci_manifests::AliasRow::gate_row)
        .collect();
    crate::services::quarantine_service::enforce_hold_gate_rows(db, &gate).await?;
    // GHSA-xw69-gwpx-fgm4: a platform manifest of a held index is held too.
    crate::services::oci_manifests::enforce_parent_hold_gate(db, source_repo_id, &root_digest)
        .await?;

    let rows: Vec<(String, i64, String)> = sqlx::query_as(
        "SELECT digest, size_bytes, storage_key FROM oci_blobs \
         WHERE repository_id = $1 AND digest = ANY($2)",
    )
    .bind(source_repo_id)
    .bind(&blob_digests)
    .fetch_all(db)
    .await?;
    let mut by_digest: HashMap<String, (i64, String)> = rows
        .into_iter()
        .map(|(digest, size, key)| (digest, (size, key)))
        .collect();
    let mut blobs = Vec::with_capacity(blob_digests.len());
    for digest in blob_digests {
        let Some((size_bytes, storage_key)) = by_digest.remove(&digest) else {
            return Err(AppError::Internal(format!(
                "Blob {digest} of {image}:{reference} is missing from the source repository"
            )));
        };
        blobs.push(BlobRow {
            digest,
            size_bytes,
            storage_key,
        });
    }

    // Resolve the entire source graph before the first child write.
    // A worker loss anywhere in the copy then leaves durable candidates.
    let mut keys: Vec<_> = manifests
        .iter()
        .map(|m| manifest_storage_key(&m.digest))
        .chain(blobs.iter().map(|b| b.storage_key.clone()))
        .collect();
    keys.sort();
    keys.dedup();
    let mut journal = db.begin().await?;
    for key in keys {
        crate::services::artifact_service::record_unrecorded_copy_gc_candidate(
            &mut journal,
            target_repo,
            &key,
        )
        .await?;
    }
    journal.commit().await?;

    for m in &manifests {
        copy_object_if_missing(
            source,
            target,
            &manifest_storage_key(&m.digest),
            Some(m.body.clone()),
        )
        .await?;
    }

    for blob in &blobs {
        copy_object_if_missing(source, target, &blob.storage_key, None).await?;
    }

    Ok(Some(PreparedOciImage {
        image: image.to_string(),
        reference: reference.to_string(),
        manifests,
        blobs,
    }))
}

/// Copy one content-addressed object unless the target already holds it. On a
/// shared cloud backend the source and target keys are the same object, so
/// the existence check also stops a read and a write of one key at once.
async fn copy_object_if_missing(
    source: &dyn StorageBackend,
    target: &dyn StorageBackend,
    key: &str,
    body: Option<Bytes>,
) -> Result<()> {
    if target.exists(key).await? {
        return Ok(());
    }
    // A promotion that writes bytes is refused at the disk block threshold
    // (#5191); one whose objects the target already holds is not.
    if let Some(refusal) = crate::services::quota::disk::refusal(None) {
        return Err(AppError::QuotaRefused(Box::new(refusal)));
    }
    let copied = match body {
        Some(body) => target.put(key, body).await,
        None => match source.get_stream(key).await {
            Ok(stream) => target.put_stream(key, stream).await.map(|_| ()),
            Err(e) => Err(e),
        },
    };
    copied.map_err(|e| AppError::Internal(format!("Failed to copy {key}: {e}")))
}

impl PreparedOciImage {
    /// Hold existing rows until registration so an eviction cannot turn
    /// a deduplicated layer into an uncharged insertion. The walk already
    /// deduplicates digests. A concurrent insertion can only overestimate.
    pub(crate) async fn additional_blob_bytes(
        &self,
        conn: &mut sqlx::PgConnection,
        target: Uuid,
    ) -> Result<i64> {
        let digests: Vec<_> = self.blobs.iter().map(|b| b.digest.as_str()).collect();
        let present: Vec<String> = sqlx::query_scalar(
            "SELECT digest FROM oci_blobs WHERE repository_id = $1 AND digest = ANY($2) \
             ORDER BY digest FOR KEY SHARE",
        )
        .bind(target)
        .bind(&digests)
        .fetch_all(conn)
        .await?;
        let present: HashSet<_> = present.into_iter().collect();
        self.blobs
            .iter()
            .filter(|b| !present.contains(&b.digest))
            .try_fold(0i64, |sum, b| {
                sum.checked_add(b.size_bytes)
                    .ok_or_else(|| AppError::Validation("Image size exceeds the limit".into()))
            })
    }

    /// Match native OCI pushes: catalog tags only, and include the child
    /// manifests in the displayed size of a multi-platform index.
    pub(crate) async fn register_package(
        &self,
        db: &PgPool,
        repository_id: Uuid,
        artifact: &crate::models::artifact::Artifact,
    ) {
        if !oci_reference_is_tag(&self.reference) {
            return;
        }
        let child_size = match self.manifests.first() {
            Some(root) if matches!(root.class, ManifestClass::Index) => {
                index_child_artifact_size_sum(db, repository_id, &root.digest).await
            }
            _ => 0,
        };
        crate::services::package_service::PackageService::new(db.clone())
            .try_create_or_update_from_artifact(
                repository_id,
                &self.image,
                &self.reference,
                artifact.size_bytes.saturating_add(child_size),
                &artifact.checksum_sha256,
                None,
                Some(serde_json::json!({ "format": "docker" })),
            )
            .await;
    }

    /// Every object key this image wrote (or found) in the target storage:
    /// each manifest and each blob. What a promotion that fails after
    /// [`prepare`] journals for storage GC.
    pub(crate) fn storage_keys(&self) -> Vec<String> {
        self.manifests
            .iter()
            .map(|m| manifest_storage_key(&m.digest))
            .chain(self.blobs.iter().map(|b| b.storage_key.clone()))
            .collect()
    }

    /// Every digest [`Self::register_in_tx`] takes the manifest lock on: each
    /// manifest, and each child an index among them names. Pure.
    pub(crate) fn manifest_lock_digests(&self) -> Vec<String> {
        let mut digests: Vec<String> = Vec::new();
        for m in &self.manifests {
            digests.push(m.digest.clone());
            if matches!(m.class, ManifestClass::Index) {
                digests.extend(extract_child_digests(&m.body));
            }
        }
        digests.sort();
        digests.dedup();
        digests
    }

    /// Record the image for `target_repo_id` inside the caller's transaction:
    /// the `oci_blobs` rows, then every manifest through
    /// [`persist_tag_and_refs_in_tx`] (the same tag, reference and
    /// `oci_manifests` writes a push makes). Child manifests are recorded
    /// under their digest, with their own `artifacts` row, exactly as a
    /// by-digest push records them; the root is recorded under the promoted
    /// reference and its `artifacts` row is left to the caller.
    pub(crate) async fn register_in_tx(
        &self,
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        target_repo_id: Uuid,
        uploaded_by: Uuid,
    ) -> std::result::Result<(), sqlx::Error> {
        if !self.blobs.is_empty() {
            let digests: Vec<&str> = self.blobs.iter().map(|b| b.digest.as_str()).collect();
            let sizes: Vec<i64> = self.blobs.iter().map(|b| b.size_bytes).collect();
            let keys: Vec<&str> = self.blobs.iter().map(|b| b.storage_key.as_str()).collect();
            sqlx::query(
                "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
                 SELECT $1, d, s, k FROM UNNEST($2::text[], $3::bigint[], $4::text[]) AS t(d, s, k) \
                 ON CONFLICT (repository_id, digest) DO UPDATE SET pending_delete_at = NULL",
            )
            .bind(target_repo_id)
            .bind(&digests)
            .bind(&sizes)
            .bind(&keys)
            .execute(&mut **tx)
            .await?;
        }

        // #6581: the per-(repository, digest) manifest lock on every manifest
        // of the image (and every child an index names) in ONE sorted call,
        // before the first is registered, so this transaction never holds one
        // manifest's lock while waiting for another's: a lifecycle unwind of
        // the same digests in the target takes them in the same order.
        crate::services::oci_manifests::lock_digests_in_tx(
            tx,
            target_repo_id,
            &self.manifest_lock_digests(),
        )
        .await?;

        // Children before the root, so every reference the root records
        // already resolves when its tag lands.
        for (i, m) in self.manifests.iter().enumerate().rev() {
            let is_root = i == 0;
            let tag = if is_root { &self.reference } else { &m.digest };
            persist_tag_and_refs_in_tx(
                tx,
                target_repo_id,
                &self.image,
                tag,
                &m.digest,
                &m.content_type,
                &m.class,
                &m.body,
            )
            .await?;
            if is_root {
                continue;
            }
            let (size, origin) = match &m.source_row {
                Some((size, origin)) => (*size, origin.clone()),
                None => (manifest_total_size(&m.body), None),
            };
            upsert_manifest_artifact(
                &mut **tx,
                target_repo_id,
                &self.image,
                &m.digest,
                &m.digest,
                &m.content_type,
                &manifest_storage_key(&m.digest),
                size,
                Some(uploaded_by),
                origin.as_ref(),
            )
            .await?;
        }
        Ok(())
    }
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::parse_manifest_artifact_path;

    #[tokio::test]
    async fn promotion_counts_only_new_blob_bytes_in_target_6978() {
        use super::{BlobRow, PreparedOciImage};
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let blob = |hex: &str, size_bytes| BlobRow {
            digest: format!("sha256:{}", hex.repeat(64)),
            storage_key: format!("oci-blobs/sha256:{}", hex.repeat(64)),
            size_bytes,
        };
        let image = PreparedOciImage {
            image: "team/probe".into(),
            reference: "test".into(),
            manifests: Vec::new(),
            blobs: vec![blob("a", 8192), blob("b", 128)],
        };
        let mut tx = fx.pool.begin().await.unwrap();
        for (i, expected) in [8320, 128, 0].into_iter().enumerate() {
            assert_eq!(
                image
                    .additional_blob_bytes(&mut tx, fx.repo_id)
                    .await
                    .unwrap(),
                expected
            );
            if let Some(b) = image.blobs.get(i) {
                sqlx::query(
                    "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
                     VALUES ($1, $2, $3, $4)",
                )
                .bind(fx.repo_id)
                .bind(&b.digest)
                .bind(b.size_bytes)
                .bind(&b.storage_key)
                .execute(&mut *tx)
                .await
                .unwrap();
            }
        }
        tx.rollback().await.unwrap();
        fx.teardown().await;
    }

    #[tokio::test]
    async fn registers_promoted_oci_tag_sizes_without_cataloging_digest_aliases() {
        use super::{ManifestClass, PreparedOciImage, WalkedManifest};
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::models::artifact::Artifact;

        let Some(fixture) = tdh::Fixture::setup("local", "docker").await else {
            return;
        };
        let child_checksum = "a".repeat(64);
        let index_checksum = "b".repeat(64);
        let child_digest = format!("sha256:{child_checksum}");
        let index_digest = format!("sha256:{index_checksum}");
        let insert_artifact = |path: String, checksum: String, size: i64| {
            sqlx::query_as::<_, Artifact>(
                "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, 'team/probe', $3, $4, 'application/json', $2) RETURNING *",
            )
            .bind(fixture.repo_id)
            .bind(path)
            .bind(size)
            .bind(checksum)
        };
        let child = insert_artifact(
            format!("v2/team/probe/manifests/{child_digest}"),
            child_checksum,
            37,
        )
        .fetch_one(&fixture.pool)
        .await
        .expect("insert child manifest artifact");
        let index = insert_artifact("v2/team/probe/manifests/multi".into(), index_checksum, 11)
            .fetch_one(&fixture.pool)
            .await
            .expect("insert promoted index artifact");
        sqlx::query(
            "INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id) \
             VALUES ($1, $2, $3)",
        )
        .bind(&index_digest)
        .bind(&child_digest)
        .bind(fixture.repo_id)
        .execute(&fixture.pool)
        .await
        .expect("record the promoted index's child");

        let manifest = |digest: String, class: ManifestClass| WalkedManifest {
            digest,
            content_type: "application/json".into(),
            class,
            body: bytes::Bytes::new(),
            source_row: None,
        };
        let mut image = PreparedOciImage {
            image: "team/probe".into(),
            reference: child_digest.clone(),
            manifests: vec![manifest(child_digest.clone(), ManifestClass::Image)],
            blobs: Vec::new(),
        };
        image
            .register_package(&fixture.pool, fixture.repo_id, &child)
            .await;
        image.reference = "single".into();
        image
            .register_package(&fixture.pool, fixture.repo_id, &child)
            .await;
        image.reference = "multi".into();
        image
            .manifests
            .insert(0, manifest(index_digest, ManifestClass::Index));
        image
            .register_package(&fixture.pool, fixture.repo_id, &index)
            .await;

        let versions: Vec<(String, i64, String)> = sqlx::query_as(
            "SELECT pv.version, pv.size_bytes, pv.checksum_sha256 \
             FROM packages p JOIN package_versions pv ON pv.package_id = p.id \
             WHERE p.repository_id = $1 AND p.name = 'team/probe' ORDER BY pv.version",
        )
        .bind(fixture.repo_id)
        .fetch_all(&fixture.pool)
        .await
        .expect("read destination OCI catalog");
        fixture.teardown().await;

        assert_eq!(
            versions,
            vec![
                ("multi".to_string(), 48, index.checksum_sha256),
                ("single".to_string(), 37, child.checksum_sha256),
            ],
        );
    }

    /// #6581: `register_in_tx` locks every manifest of the image, and every
    /// child an index names, in one sorted, de-duplicated call.
    #[test]
    fn manifest_lock_digests_are_every_manifest_and_child_sorted_once() {
        use super::{PreparedOciImage, WalkedManifest};
        use crate::api::handlers::oci_v2::ManifestClass;
        let (a, b, c) = (
            format!("sha256:{}", "a".repeat(64)),
            format!("sha256:{}", "b".repeat(64)),
            format!("sha256:{}", "c".repeat(64)),
        );
        let index = format!(
            r#"{{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{c}","size":1}},{{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"{a}","size":1}}]}}"#
        );
        let walked = |digest: &str, class: ManifestClass, body: &str| WalkedManifest {
            digest: digest.to_string(),
            content_type: String::new(),
            class,
            body: bytes::Bytes::from(body.to_string()),
            source_row: None,
        };
        // Root index `b` first, then its children in walk order (c, a).
        let image = PreparedOciImage {
            image: "app".into(),
            reference: "v1".into(),
            manifests: vec![
                walked(&b, ManifestClass::Index, &index),
                walked(&c, ManifestClass::Image, "{}"),
                walked(&a, ManifestClass::Image, "{}"),
            ],
            blobs: Vec::new(),
        };
        assert_eq!(image.manifest_lock_digests(), vec![a, b, c]);
    }

    #[test]
    fn parses_tag_and_digest_manifest_paths() {
        assert_eq!(
            parse_manifest_artifact_path("v2/probe/manifests/1"),
            Some(("probe", "1"))
        );
        assert_eq!(
            parse_manifest_artifact_path("v2/team/app/manifests/sha256:abc"),
            Some(("team/app", "sha256:abc"))
        );
    }

    #[test]
    fn rejects_non_manifest_paths() {
        for path in [
            "com/example/app-1.0.jar",
            "v2/probe/blobs/sha256:abc",
            "v2//manifests/1",
            "v2/probe/manifests/",
            "probe/manifests/1",
        ] {
            assert_eq!(parse_manifest_artifact_path(path), None, "{path}");
        }
    }
}
