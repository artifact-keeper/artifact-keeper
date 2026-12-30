//! One-shot repair for Docker/OCI artifacts imported by earlier migration
//! runs (#2457).
//!
//! Before #2457 the migration worker stored Docker/OCI manifest and blob
//! bytes under generic CAS keys and inserted only `artifacts` rows — it
//! never registered anything in the OCI index (`oci_tags`, `oci_blobs`,
//! `oci_manifest_refs`, `manifest_blob_refs`). The V2 pull path resolves
//! exclusively through that index, so every migrated tag returned
//! `MANIFEST_UNKNOWN` even though the migration job reported success and
//! the UI/download API showed the artifacts.
//!
//! This module walks docker/oci `artifacts` rows whose paths look like
//! manifests but that have no matching `oci_tags` row, re-derives the
//! image/reference from the preserved source path, copies the manifest
//! bytes to the digest-addressed `oci-manifests/<digest>` key, registers
//! referenced blobs into `oci_blobs` (reusing each blob's existing CAS
//! `storage_key` — the blob-serve path honors arbitrary keys), and calls
//! the same tag and reference writes the live push path uses, except that
//! it never moves a tag that already exists (#6805): a tag a later push moved
//! to a newer manifest keeps it, and the migrated manifest is registered
//! under its digest instead.
//!
//! Additive-only: nothing is deleted or rewritten. Idempotent: after the
//! first successful pass the candidate query returns zero rows (each
//! repaired manifest now has its `oci_tags` row). Best-effort: a single
//! unreadable/malformed candidate is logged at WARN and skipped, never
//! failing startup. Spawned in the background from `main.rs` (next to the
//! `manifest_blob_refs` backfill) so it cannot delay the HTTP listener.

use std::sync::Arc;

use sqlx::{PgPool, Row};
use uuid::Uuid;

use crate::services::migration_worker::{classify_oci_source_artifact, OciRole};
use crate::services::oci_manifest_refs_backfill::MAX_INDEX_MANIFEST_BYTES;
use crate::storage::{StorageLocation, StorageRegistry};

/// SQL predicate (on an `artifacts` row aliased `a`) for the manifest-shaped
/// paths this repair treats as candidates: the canonical
/// `v2/<image>/manifests/<reference>` rows the push path writes, and the
/// source-layout `manifest.json` / `list.manifest.json` rows older imports
/// wrote.
///
/// A macro rather than a `const` so it can be spliced into other SQL literals
/// with `concat!`. The OCI by-digest delete
/// ([`crate::api::handlers::oci_v2::SELECT_DIGEST_MANIFEST_ROWS_SQL`])
/// soft-deletes exactly this shape for the image it names, so every row this
/// repair could pick up for a deleted digest under that image is tombstoned by
/// that delete (#4450, #4466). One definition keeps the two from drifting.
///
/// The one-argument form takes the row's alias, for a statement that compares
/// two `artifacts` rows.
macro_rules! reindex_manifest_path_shape_sql {
    () => {
        $crate::services::oci_migration_reindex::reindex_manifest_path_shape_sql!("a")
    };
    ($t:literal) => {
        concat!(
            "(",
            $t,
            ".path LIKE '%/manifest.json' \
          OR ",
            $t,
            ".path LIKE '%/list.manifest.json' \
          OR ",
            $t,
            ".path LIKE '%/manifests/%')"
        )
    };
}
pub(crate) use reindex_manifest_path_shape_sql;

/// Candidate scan for [`select_unregistered_manifests`].
///
/// `deleted_by_digest_paths` feeds the #4450 guard: a live manifest row is NOT
/// a candidate when the same manifest (same repository, same checksum) was
/// explicitly deleted by digest UNDER THE SAME IMAGE NAME no earlier than this
/// row was last written. The marker is the soft-deleted
/// `.../manifests/sha256:<hex>` row that delete leaves; a tag-name delete only
/// tombstones a tag-path row and never matches. The query returns the marker
/// paths and [`select_unregistered_manifests`] applies the image-name scope
/// ([`deleted_by_digest_marker_applies`]), because a by-digest delete is
/// scoped to its image name (#4466): a marker under `xa` must not stop the
/// repair of `xb`'s row for the same digest. The image a path names is
/// derived by the same classifier the repair uses, which no SQL predicate
/// could mirror across the source layouts.
/// Without it, a tag row that a by-digest delete missed (an older replica
/// during a rolling upgrade, or data written before the fix) is
/// indistinguishable from a never-indexed migrated manifest, and the repair
/// would re-register the deleted image on the next start. The time bound
/// keeps a manifest written again after the delete repairable.
///
/// The guard only works when that digest-path row exists, i.e. when the image
/// was also pushed (or imported) by digest. A by-digest delete made before the
/// fix, or served by an older replica during the rollout, of an image pushed
/// only by tag (`skopeo copy --all` pushes an index that way) leaves no marker
/// at all. So the scan is also gated to rows the migration worker imported
/// (#4465): `artifacts.origin` records `kind = migration` for every import
/// (stamped by the worker since #4050, and re-stamped for older imports
/// matched to their `migration_items` by migration 270), and is immutable. A
/// row the native push path wrote carries the `hosted` origin and is never a
/// repair candidate, whatever happened to its index rows. The residual case is
/// a MIGRATED image pushed only by tag and deleted by digest on an older
/// release, which still looks like a never-indexed import.
///
/// A REST/UI delete of a by-digest row (`delete_artifact`, one-row semantics)
/// leaves the same marker. That is accepted: its sibling tag rows keep their
/// `oci_tags` entries (the REST unwind is `NamedReference`), so they are not
/// candidates in the first place; the marker only matters if such a sibling
/// later loses its index row by some other route.
const SELECT_UNREGISTERED_MANIFESTS_SQL: &str = concat!(
    r#"
        SELECT a.repository_id AS repository_id,
               r.key AS repo_key,
               a.path AS path,
               a.size_bytes AS size_bytes,
               a.storage_key AS storage_key,
               r.storage_backend AS storage_backend,
               r.storage_path AS storage_path,
               ARRAY(
                   SELECT d.path::text FROM artifacts d
                   WHERE d.repository_id = a.repository_id
                     AND d.checksum_sha256 = a.checksum_sha256
                     AND d.is_deleted = true
                     AND d.path LIKE ('%/manifests/sha256:' || a.checksum_sha256)
                     AND COALESCE(d.deleted_at, d.updated_at) >= a.updated_at
               ) AS deleted_by_digest_paths
        FROM artifacts a
        JOIN repositories r ON r.id = a.repository_id
        WHERE lower(r.format::text) IN ('docker', 'oci')
          AND a.is_deleted = false
          AND a.origin ->> 'kind' = 'migration'
          AND "#,
    reindex_manifest_path_shape_sql!(),
    r#"
          AND NOT EXISTS (
                SELECT 1 FROM oci_tags ot
                WHERE ot.repository_id = a.repository_id
                  AND ot.manifest_digest = 'sha256:' || a.checksum_sha256
          )
        "#
);

/// Result of a repair pass. Returned for tracing and tests.
#[derive(Debug, Default, Clone, Copy)]
pub struct RepairStats {
    /// Candidate `artifacts` rows examined (docker/oci, manifest-shaped
    /// path, no matching `oci_tags` row).
    pub candidates_scanned: usize,
    /// Manifests registered into the OCI index (tag row + refs written).
    pub manifests_registered: usize,
    /// Blob rows inserted (or resurrected) into `oci_blobs`.
    pub blobs_registered: usize,
    /// Child (per-arch) manifests of an image index registered from present
    /// artifacts rows (#2457 F2 index recursion).
    pub children_registered: usize,
    /// Candidates whose path did not classify as a manifest after prefix
    /// stripping. Left untouched; not an error.
    pub candidates_skipped: usize,
    /// Candidates that could not be processed (bytes missing from storage,
    /// digest mismatch, malformed JSON, DB write failure). Logged at WARN;
    /// retried on the next restart.
    pub candidates_failed: usize,
    /// Registered tags found to be HOLLOW — an image whose referenced blobs
    /// are missing, or an index whose children are unresolvable. AK cannot
    /// fabricate never-transferred bytes; these repos need re-migration and
    /// are surfaced in the startup WARN (#2457 F2 startup repair).
    pub hollow_tags_flagged: usize,
    /// Orphan `oci_tags` rows (migrated manifest whose backing artifact was
    /// soft-deleted, leaving a tag with no live artifacts row) dropped so
    /// they 404 cleanly instead of resolving to a phantom manifest.
    pub orphan_tags_reconciled: usize,
    /// Registered manifests whose tag already named another manifest (#6805):
    /// the tag was left alone and the manifest registered under its digest.
    /// Also counted in `manifests_registered`.
    pub existing_tags_kept: usize,
}

/// Run the one-shot repair. Never errors at the function boundary — all
/// per-candidate failures are logged and counted so server startup is
/// never blocked by a single corrupt row.
pub async fn run_repair(db: &PgPool, registry: Arc<StorageRegistry>) -> RepairStats {
    let candidates = match select_unregistered_manifests(db).await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                error = %e,
                "OCI migration reindex: failed to scan candidates; skipping"
            );
            return RepairStats::default();
        }
    };

    let mut stats = RepairStats {
        candidates_scanned: candidates.len(),
        ..RepairStats::default()
    };

    // Register any unregistered migrated manifests (hollow-image repair). This
    // loop is a no-op when there are no candidates, but the orphan/hollow
    // reconciliation below MUST still run: an orphan tag (a migrated manifest
    // whose backing `artifacts` row was later soft-deleted) can exist with no
    // unregistered-manifest candidate at all, so it cannot be gated behind a
    // non-empty candidate set.
    if !candidates.is_empty() {
        tracing::info!(
            candidate_count = candidates.len(),
            "OCI migration reindex: registering migrated Docker/OCI manifests"
        );

        for candidate in candidates {
            match process_candidate(db, &registry, &candidate).await {
                Ok(Some(counts)) => {
                    stats.manifests_registered += 1;
                    if counts.kept_existing_tag {
                        stats.existing_tags_kept += 1;
                    }
                    stats.blobs_registered += counts.blobs;
                    stats.children_registered += counts.children;
                }
                Ok(None) => stats.candidates_skipped += 1,
                Err(e) => {
                    tracing::warn!(
                        repository_id = %candidate.repository_id,
                        path = %candidate.path,
                        error = %e,
                        "OCI migration reindex: skipped candidate"
                    );
                    stats.candidates_failed += 1;
                }
            }
        }
    }

    // #2457 F2 startup repair: reconcile the hollow/orphan state left by
    // v1.5.7 migrations (tags registered, referenced content never fetched).
    // Conservative — a healthy DB is untouched: only tags whose backing
    // artifact was soft-deleted are dropped, and hollow tags are merely
    // flagged (AK cannot fabricate never-transferred bytes) so operators know
    // which repos to re-migrate.
    match reconcile_hollow_and_orphan_tags(db).await {
        Ok(recon) => {
            stats.hollow_tags_flagged = recon.hollow_tags_flagged;
            stats.orphan_tags_reconciled = recon.orphan_tags_reconciled;
            if !recon.hollow_repos.is_empty() {
                tracing::warn!(
                    hollow_tags = recon.hollow_tags_flagged,
                    repositories = ?recon.hollow_repos,
                    "OCI migration reindex: hollow Docker/OCI tags detected \
                     (referenced blobs/child manifests were never transferred); \
                     re-run the migration for these repositories to make the \
                     images pullable"
                );
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "OCI migration reindex: hollow/orphan reconciliation skipped");
        }
    }

    tracing::info!(
        candidates_scanned = stats.candidates_scanned,
        manifests_registered = stats.manifests_registered,
        blobs_registered = stats.blobs_registered,
        children_registered = stats.children_registered,
        candidates_skipped = stats.candidates_skipped,
        candidates_failed = stats.candidates_failed,
        hollow_tags_flagged = stats.hollow_tags_flagged,
        orphan_tags_reconciled = stats.orphan_tags_reconciled,
        existing_tags_kept = stats.existing_tags_kept,
        "OCI migration reindex: complete"
    );
    stats
}

/// Outcome of the conservative hollow/orphan reconciliation pass.
#[derive(Debug, Default)]
struct ReconcileOutcome {
    hollow_tags_flagged: usize,
    orphan_tags_reconciled: usize,
    hollow_repos: Vec<String>,
}

/// Reconcile the two data-fidelity defects a v1.5.7 Docker migration leaves.
///
/// 1. ORPHAN tags (#2457 F3, historical): a migrated manifest whose backing
///    `artifacts` row was later soft-deleted leaves an `oci_tags` row with no
///    live artifact. It is dropped so the tag 404s cleanly. The criterion is
///    deliberately narrow — the tag must match a *tombstoned* (`is_deleted =
///    true`) artifacts row and NOT any live one — so a natively `docker push`ed
///    tag (which has no `artifacts` row at all) is never touched, and neither
///    is a healthy migrated tag.
///
/// 2. HOLLOW tags (#2457 F1, historical): a tag that IS backed by a live
///    artifact but whose referenced content is incomplete — an image with a
///    `manifest_blob_refs` edge to a digest that has no `oci_blobs` row, or an
///    index with an `oci_manifest_refs` child that resolves to neither a tag
///    nor a blob. These cannot be fixed here (the bytes were never
///    transferred); they are counted and their repositories returned for a
///    WARN so operators re-migrate. Remote repositories are not checked: a
///    pull-through cache routinely holds an index without the children of
///    platforms nobody pulled, or a manifest whose layers the client already
///    had, and fetches either from its upstream on first request (#7159).
async fn reconcile_hollow_and_orphan_tags(db: &PgPool) -> sqlx::Result<ReconcileOutcome> {
    let mut outcome = ReconcileOutcome::default();

    // --- 1. Drop orphan tags (tombstoned backing artifact only). ---
    let dropped = sqlx::query(
        r#"
        DELETE FROM oci_tags ot
        USING repositories r
        WHERE ot.repository_id = r.id
          AND lower(r.format::text) IN ('docker', 'oci')
          AND EXISTS (
                SELECT 1 FROM artifacts a
                WHERE a.repository_id = ot.repository_id
                  AND 'sha256:' || a.checksum_sha256 = ot.manifest_digest
                  AND a.is_deleted = true
          )
          AND NOT EXISTS (
                SELECT 1 FROM artifacts a
                WHERE a.repository_id = ot.repository_id
                  AND 'sha256:' || a.checksum_sha256 = ot.manifest_digest
                  AND a.is_deleted = false
          )
        "#,
    )
    .execute(db)
    .await?;
    outcome.orphan_tags_reconciled = dropped.rows_affected() as usize;

    // --- 2. Flag hollow tags (referenced content incomplete). ---
    let per_repo = hollow_tags_per_repo(db).await?;
    outcome.hollow_tags_flagged = per_repo.iter().map(|(_, tags)| *tags as usize).sum();
    outcome.hollow_repos = per_repo.into_iter().map(|(key, _)| key).collect();
    Ok(outcome)
}

/// Hollow tags per repository key (see [`reconcile_hollow_and_orphan_tags`]), so
/// the caller reports tags, not repositories (#7159). Remote repositories are
/// skipped: what a Remote has not cached yet it fetches from its upstream.
///
/// `COUNT(*)` also counts the digest-named `oci_tags` rows that
/// `register_child_manifest_from_artifacts` creates for each child of an index:
/// an index with one tag and three registered children that each lack a layer
/// is reported as 3 hollow tags, all of them digest rows. They are counted on
/// purpose: in that case they are the only rows that flag the repository.
async fn hollow_tags_per_repo(db: &PgPool) -> sqlx::Result<Vec<(String, i64)>> {
    sqlx::query_as(
        r#"
        SELECT r.key, COUNT(*)
        FROM oci_tags ot
        JOIN repositories r ON r.id = ot.repository_id
        WHERE lower(r.format::text) IN ('docker', 'oci')
          AND r.repo_type <> 'remote'
          AND (
            -- image manifest: a referenced blob has no oci_blobs row
            EXISTS (
                SELECT 1 FROM manifest_blob_refs br
                WHERE br.repository_id = ot.repository_id
                  AND br.manifest_digest = ot.manifest_digest
                  AND NOT EXISTS (
                        SELECT 1 FROM oci_blobs ob
                        WHERE ob.repository_id = br.repository_id
                          AND ob.digest = br.blob_digest
                  )
            )
            -- image index: a child manifest resolves to neither a tag nor a blob
            OR EXISTS (
                SELECT 1 FROM oci_manifest_refs mr
                WHERE mr.repository_id = ot.repository_id
                  AND mr.parent_digest = ot.manifest_digest
                  AND NOT EXISTS (
                        SELECT 1 FROM oci_tags c
                        WHERE c.repository_id = mr.repository_id
                          AND c.manifest_digest = mr.child_digest
                  )
            )
          )
        GROUP BY r.key
        ORDER BY r.key
        "#,
    )
    .fetch_all(db)
    .await
}

/// Blob + child-manifest registration counts from processing one candidate.
#[derive(Debug, Default, Clone, Copy)]
struct CandidateCounts {
    blobs: usize,
    children: usize,
    /// The tag already named another manifest and was kept (#6805).
    kept_existing_tag: bool,
}

#[derive(Debug)]
struct RepairCandidate {
    repository_id: Uuid,
    repo_key: String,
    path: String,
    size_bytes: i64,
    storage_key: String,
    storage_backend: String,
    storage_path: String,
}

/// Select docker/oci `artifacts` rows the migration worker imported
/// (`origin.kind = migration`, #4465) whose paths look like source-layout
/// manifests and that have no `oci_tags` row for their content digest in
/// the same repository. Rows written before #3533 carry the source-relative
/// path under a `<repo_key>/` prefix, because docker fell into the
/// version-less `migration_artifact_path` fallback, which prefixed the repo
/// key at the time (#3654 has since removed that prefix, so no NEW row of any
/// format carries it — only rows already in the database do); rows written
/// since carry the canonical `v2/<image>/manifests/<reference>` path, which
/// the `/manifests/` arm matches the same way. `artifacts.checksum_sha256` is the digest of the
/// stored bytes, so `'sha256:' || checksum_sha256` matches `manifest_digest`
/// exactly once registration has happened — making re-runs a no-op.
async fn select_unregistered_manifests(db: &PgPool) -> sqlx::Result<Vec<RepairCandidate>> {
    let rows = sqlx::query(SELECT_UNREGISTERED_MANIFESTS_SQL)
        .fetch_all(db)
        .await?;

    let candidates = rows
        .into_iter()
        .map(|r| {
            let candidate = RepairCandidate {
                repository_id: r.try_get("repository_id").unwrap_or_default(),
                repo_key: r.try_get("repo_key").unwrap_or_default(),
                path: r.try_get("path").unwrap_or_default(),
                size_bytes: r.try_get("size_bytes").unwrap_or_default(),
                storage_key: r.try_get("storage_key").unwrap_or_default(),
                storage_backend: r.try_get("storage_backend").unwrap_or_default(),
                storage_path: r.try_get("storage_path").unwrap_or_default(),
            };
            let markers: Vec<String> = r.try_get("deleted_by_digest_paths").unwrap_or_default();
            (candidate, markers)
        })
        .filter(|(c, markers)| {
            !markers
                .iter()
                .any(|m| deleted_by_digest_marker_applies(&c.path, m, &c.repo_key))
        })
        .map(|(c, _)| c)
        .collect();
    Ok(candidates)
}

/// The image name a manifest-shaped `artifacts` row belongs to, derived the
/// way the repair derives it (`<repo_key>/` prefix stripped, then the source
/// layout classified). `None` for a path that does not classify as a manifest.
/// Shared with the OCI by-digest delete, which tombstones only the rows of the
/// image it names (#4466).
pub(crate) fn manifest_row_image(path: &str, repo_key: &str) -> Option<String> {
    let path = strip_repo_prefix(path, repo_key);
    // The canonical push shape first: a tag may literally be `manifest.json`,
    // which the source-layout classifier would read as an Artifactory folder.
    if let Some((image, reference)) = path
        .strip_prefix("v2/")
        .and_then(|rest| rest.rsplit_once("/manifests/"))
    {
        let image = image.strip_prefix("-/").unwrap_or(image);
        if !image.is_empty() && !reference.is_empty() && !reference.contains('/') {
            return Some(image.to_string());
        }
    }
    match classify_oci_source_artifact(path) {
        OciRole::Manifest { image, .. } => Some(image),
        _ => None,
    }
}

/// Whether the by-digest tombstone at `marker_path` keeps the live row at
/// `candidate_path` (same repository, same checksum) out of the repair: only
/// when both name the same image (#4466). A path that does not classify errs
/// on the side of "deleted stays deleted" (#4450).
fn deleted_by_digest_marker_applies(
    candidate_path: &str,
    marker_path: &str,
    repo_key: &str,
) -> bool {
    match (
        manifest_row_image(candidate_path, repo_key),
        manifest_row_image(marker_path, repo_key),
    ) {
        (Some(candidate), Some(marker)) => candidate == marker,
        _ => true,
    }
}

/// Strip the `<repo_key>/` prefix that imports before #3533 wrote onto
/// docker `artifacts.path` values, recovering the original source-relative
/// path that [`classify_oci_source_artifact`] understands. Paths without the
/// prefix — the canonical `v2/<image>/manifests/<reference>` shape written
/// since, or hand-inserted rows — are returned unchanged; the classifier
/// reads that shape directly.
///
/// This stays a backfill for rows already stored: since #3654 the importer
/// prefixes nothing for any format, so the only `<repo_key>/`-prefixed rows
/// this can encounter are pre-existing ones.
pub(crate) fn strip_repo_prefix<'a>(path: &'a str, repo_key: &str) -> &'a str {
    path.strip_prefix(repo_key)
        .and_then(|rest| rest.strip_prefix('/'))
        .unwrap_or(path)
}

/// Whether an `artifacts` row's recorded `size_bytes` may be used to reject a
/// manifest *before* its body is read.
///
/// The pre-read check exists only to avoid buffering something huge; the
/// authoritative cap is the `body.len()` check after the read, which is
/// unconditional. For rows under
/// [`OCI_MANIFEST_STORAGE_PREFIX`](crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX)
/// the column does not describe the stored object at all: the push path writes
/// `oci_v2::manifest_total_size` there, i.e. `config.size` plus the sum of
/// `layers[].size` — the aggregate *image* size (#3286). Comparing a 4 MiB
/// object cap against a 322 MB image size rejected perfectly ordinary
/// manifests: the reporter saw 8,069 candidates skipped with
/// `manifest body exceeds 4194304 bytes (got 322036591)` while the objects
/// themselves were ~3 KB. Those rows now skip the pre-read guard and are bounded
/// by the post-read `body.len()` check like any other manifest.
///
/// Pure so both call sites share one rule and the behaviour is unit-testable
/// without storage.
fn row_size_exceeds_cap(storage_key: &str, row_size_bytes: i64) -> bool {
    !storage_key.starts_with(crate::storage::keys::OCI_MANIFEST_STORAGE_PREFIX)
        && row_size_bytes > MAX_INDEX_MANIFEST_BYTES as i64
}

/// Repair a single candidate. Returns `Ok(Some(blob_rows))` when the
/// manifest was registered, `Ok(None)` when the path did not classify as
/// a manifest (skipped), and `Err` for real failures.
async fn process_candidate(
    db: &PgPool,
    registry: &StorageRegistry,
    candidate: &RepairCandidate,
) -> Result<Option<CandidateCounts>, String> {
    let source_path = strip_repo_prefix(&candidate.path, &candidate.repo_key);
    let (image, reference) = match classify_oci_source_artifact(source_path) {
        OciRole::Manifest { image, reference } => (image, reference),
        _ => return Ok(None),
    };

    if row_size_exceeds_cap(&candidate.storage_key, candidate.size_bytes) {
        return Err(format!(
            "manifest body exceeds {} bytes (got {}); refusing to buffer",
            MAX_INDEX_MANIFEST_BYTES, candidate.size_bytes
        ));
    }

    let location = StorageLocation {
        backend: candidate.storage_backend.clone(),
        path: candidate.storage_path.clone(),
    };
    let storage = registry
        .backend_for(&location)
        .map_err(|e| format!("resolve storage backend: {}", e))?;

    let body = storage
        .get(&candidate.storage_key)
        .await
        .map_err(|e| format!("read manifest bytes from storage: {}", e))?;
    if body.len() > MAX_INDEX_MANIFEST_BYTES {
        return Err(format!(
            "manifest body exceeds {} bytes (got {}); refusing to parse",
            MAX_INDEX_MANIFEST_BYTES,
            body.len()
        ));
    }

    let digest = crate::api::handlers::oci_digest::compute_sha256(&body);
    // A digest-shaped reference asserts content-addressed identity; refuse
    // to register bytes that do not hash to it.
    if reference.starts_with("sha256:") && reference != digest {
        return Err(format!(
            "content digest {} does not match path-derived reference {}",
            digest, reference
        ));
    }

    let class = crate::api::handlers::oci_v2::classify_manifest(&body);
    if matches!(
        class,
        crate::api::handlers::oci_v2::ManifestClass::Malformed
    ) {
        return Err("body is neither an image manifest nor an image index".to_string());
    }

    // Copy the bytes to the digest-addressed key the V2 pull path reads.
    // The CAS copy is left in place (the `artifacts` row still points at
    // it); manifests are tiny so the duplication is negligible.
    let manifest_key = crate::api::handlers::oci_v2::manifest_storage_key(&digest);
    let already_stored = storage.exists(&manifest_key).await.unwrap_or(false);
    if !already_stored {
        storage
            .put(&manifest_key, body.clone())
            .await
            .map_err(|e| format!("write manifest to {}: {}", manifest_key, e))?;
    }

    // Register the blobs an image manifest references from present artifacts
    // rows (an index has none — `extract_blob_refs` returns empty for it).
    let blobs_registered =
        register_present_blobs(db, candidate.repository_id, &candidate.path, &body).await?;

    // Media type from the BODY's own `mediaType` (no client header exists
    // here); a Docker schema2 body stored under the OCI media type makes
    // `docker pull` reject the manifest as a mediaType mismatch.
    let content_type = crate::api::handlers::oci_v2::stored_media_type_for(
        &class,
        &crate::api::handlers::oci_v2::resolve_manifest_content_type(None, &body),
    );
    // #6805: insert the tag only if it is missing. This row was selected
    // because no tag names its digest, which is also true when a later push
    // moved the tag to a newer manifest; an upsert here would move it back.
    let kept_digest = crate::api::handlers::oci_v2::persist_tag_if_absent_and_refs(
        db,
        candidate.repository_id,
        &image,
        &reference,
        &digest,
        &content_type,
        &class,
        &body,
    )
    .await
    .map_err(|e| format!("persist tag and refs: {}", e))?;
    if let Some(kept) = &kept_digest {
        tracing::info!(
            repository_id = %candidate.repository_id,
            path = %candidate.path,
            image = %image,
            tag = %reference,
            tag_digest = %kept,
            migrated_digest = %digest,
            "OCI migration reindex: tag already names another manifest; kept it \
             and registered the migrated manifest by digest"
        );
    }

    // #2457 F2 index recursion: for an image INDEX, register each child
    // manifest from its own (present) artifacts row so multi-arch images pull.
    // Children whose bytes were never migrated are logged and left for a
    // re-migration — the parent tag resolving is strictly better than nothing.
    let mut children_registered = 0usize;
    if matches!(class, crate::api::handlers::oci_v2::ManifestClass::Index) {
        for child_digest in crate::api::handlers::oci_v2::extract_child_digests(&body) {
            match register_child_manifest_from_artifacts(
                db,
                registry,
                candidate,
                &image,
                &child_digest,
            )
            .await?
            {
                Some(child_blobs) => {
                    children_registered += 1;
                    // child blobs count toward the same blob tally.
                    // (kept separate from `blobs_registered` for clarity)
                    let _ = child_blobs;
                }
                None => {
                    tracing::warn!(
                        repository_id = %candidate.repository_id,
                        manifest_path = %candidate.path,
                        child_digest = %child_digest,
                        "OCI migration reindex: index child manifest has no artifacts \
                         row; child will 404 until re-migrated"
                    );
                }
            }
        }
    }

    Ok(Some(CandidateCounts {
        blobs: blobs_registered,
        children: children_registered,
        kept_existing_tag: kept_digest.is_some(),
    }))
}

/// Register the config/layer blobs an image manifest references, reusing each
/// blob's existing CAS `storage_key` from its `artifacts` row (blob-serve
/// honors arbitrary keys). A referenced blob whose artifacts row is absent is
/// logged and skipped — the tag resolving beats MANIFEST_UNKNOWN and the gap
/// is visible in the logs. Returns the number of blob rows written.
async fn register_present_blobs(
    db: &PgPool,
    repository_id: Uuid,
    manifest_path: &str,
    body: &[u8],
) -> Result<usize, String> {
    let mut registered = 0usize;
    for blob_ref in crate::api::handlers::oci_v2::extract_blob_refs(body) {
        let Some(hex) = blob_ref.digest.strip_prefix("sha256:") else {
            continue;
        };
        let blob_row: Option<(String, i64)> = sqlx::query_as(
            "SELECT storage_key, size_bytes FROM artifacts \
             WHERE repository_id = $1 AND checksum_sha256 = $2 AND is_deleted = false \
             LIMIT 1",
        )
        .bind(repository_id)
        .bind(hex)
        .fetch_optional(db)
        .await
        .map_err(|e| format!("look up blob artifact row: {}", e))?;

        match blob_row {
            Some((blob_storage_key, blob_size)) => {
                sqlx::query(
                    "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
                     VALUES ($1, $2, $3, $4) \
                     ON CONFLICT (repository_id, digest) DO UPDATE SET pending_delete_at = NULL",
                )
                .bind(repository_id)
                .bind(&blob_ref.digest)
                .bind(blob_size)
                .bind(&blob_storage_key)
                .execute(db)
                .await
                .map_err(|e| format!("insert oci_blobs row: {}", e))?;
                registered += 1;
            }
            None => {
                tracing::warn!(
                    repository_id = %repository_id,
                    manifest_path = %manifest_path,
                    blob_digest = %blob_ref.digest,
                    "OCI migration reindex: referenced blob has no artifacts row; \
                     layer will 404 until re-migrated"
                );
            }
        }
    }
    Ok(registered)
}

/// Register one child (per-arch) manifest of an image index from its present
/// `artifacts` row: copy its bytes to the digest-addressed manifest key,
/// register it via `persist_tag_and_refs` (reference == digest, exactly as the
/// live push path records a manifest pushed by digest), and register the
/// child's own config/layer blobs. Returns `Ok(None)` when the child manifest
/// has no present artifacts row (never transferred), `Ok(Some(child_blobs))`
/// otherwise.
async fn register_child_manifest_from_artifacts(
    db: &PgPool,
    registry: &StorageRegistry,
    candidate: &RepairCandidate,
    image: &str,
    child_digest: &str,
) -> Result<Option<usize>, String> {
    let Some(hex) = child_digest.strip_prefix("sha256:") else {
        return Ok(None);
    };
    let child_row: Option<(String, i64)> = sqlx::query_as(
        "SELECT storage_key, size_bytes FROM artifacts \
         WHERE repository_id = $1 AND checksum_sha256 = $2 AND is_deleted = false \
         LIMIT 1",
    )
    .bind(candidate.repository_id)
    .bind(hex)
    .fetch_optional(db)
    .await
    .map_err(|e| format!("look up child manifest artifact row: {}", e))?;
    let Some((child_storage_key, child_size)) = child_row else {
        return Ok(None);
    };
    if row_size_exceeds_cap(&child_storage_key, child_size) {
        return Err(format!(
            "child manifest {} exceeds {} bytes",
            child_digest, MAX_INDEX_MANIFEST_BYTES
        ));
    }

    let location = StorageLocation {
        backend: candidate.storage_backend.clone(),
        path: candidate.storage_path.clone(),
    };
    let storage = registry
        .backend_for(&location)
        .map_err(|e| format!("resolve storage backend: {}", e))?;
    let body = storage
        .get(&child_storage_key)
        .await
        .map_err(|e| format!("read child manifest bytes: {}", e))?;

    let computed = crate::api::handlers::oci_digest::compute_sha256(&body);
    if computed != child_digest {
        return Err(format!(
            "child manifest content digest {} != index-referenced {}",
            computed, child_digest
        ));
    }
    let class = crate::api::handlers::oci_v2::classify_manifest(&body);
    if matches!(
        class,
        crate::api::handlers::oci_v2::ManifestClass::Malformed
    ) {
        return Err(format!("child manifest {} is malformed", child_digest));
    }

    let manifest_key = crate::api::handlers::oci_v2::manifest_storage_key(child_digest);
    if !storage.exists(&manifest_key).await.unwrap_or(false) {
        storage
            .put(&manifest_key, body.clone())
            .await
            .map_err(|e| format!("write child manifest to {}: {}", manifest_key, e))?;
    }

    let child_blobs =
        register_present_blobs(db, candidate.repository_id, &candidate.path, &body).await?;

    let content_type = crate::api::handlers::oci_v2::stored_media_type_for(
        &class,
        &crate::api::handlers::oci_v2::resolve_manifest_content_type(None, &body),
    );
    crate::api::handlers::oci_v2::persist_tag_and_refs(
        db,
        candidate.repository_id,
        image,
        child_digest,
        child_digest,
        &content_type,
        &class,
        &body,
    )
    .await
    .map_err(|e| format!("persist child tag and refs: {}", e))?;

    Ok(Some(child_blobs))
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    // --- #3286: the pre-read cap must not read the image size ---------------

    #[test]
    fn oci_manifest_rows_skip_the_pre_read_size_guard() {
        // The reporter's exact numbers: a ~3 KB manifest object whose row
        // carries the 322 MB image size. Pre-fix this was rejected outright.
        assert!(!row_size_exceeds_cap(
            "oci-manifests/sha256:d038022855a6",
            322_036_591
        ));
    }

    #[test]
    fn non_manifest_rows_still_honour_the_pre_read_size_guard() {
        assert!(row_size_exceeds_cap(
            "cas/aa/bb/sha256:beef",
            MAX_INDEX_MANIFEST_BYTES as i64 + 1
        ));
        assert!(!row_size_exceeds_cap(
            "cas/aa/bb/sha256:beef",
            MAX_INDEX_MANIFEST_BYTES as i64
        ));
        assert!(!row_size_exceeds_cap("cas/aa/bb/sha256:beef", 0));
    }

    #[test]
    fn repair_stats_default_is_zero() {
        let s = RepairStats::default();
        assert_eq!(s.candidates_scanned, 0);
        assert_eq!(s.manifests_registered, 0);
        assert_eq!(s.blobs_registered, 0);
        assert_eq!(s.children_registered, 0);
        assert_eq!(s.hollow_tags_flagged, 0);
        assert_eq!(s.orphan_tags_reconciled, 0);
        assert_eq!(s.candidates_skipped, 0);
        assert_eq!(s.candidates_failed, 0);
        assert_eq!(s.existing_tags_kept, 0);
    }

    #[test]
    fn strip_repo_prefix_removes_key_and_slash() {
        assert_eq!(
            strip_repo_prefix("docker-local/hello/latest/manifest.json", "docker-local"),
            "hello/latest/manifest.json"
        );
    }

    #[test]
    fn strip_repo_prefix_leaves_unprefixed_paths_alone() {
        assert_eq!(
            strip_repo_prefix("hello/latest/manifest.json", "docker-local"),
            "hello/latest/manifest.json"
        );
    }

    #[test]
    fn strip_repo_prefix_requires_full_segment_match() {
        // "docker-localextra/..." must NOT be treated as prefixed by
        // "docker-local" (no separating slash).
        assert_eq!(
            strip_repo_prefix("docker-localextra/hello/manifest.json", "docker-local"),
            "docker-localextra/hello/manifest.json"
        );
    }

    fn sha256_hex_of(data: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(data);
        hex::encode(hasher.finalize())
    }

    async fn insert_prefix_artifact(
        pool: &PgPool,
        repo_id: Uuid,
        path: &str,
        checksum: &str,
        storage_key: &str,
        size: i64,
    ) {
        // #4465: the repair only considers rows the migration worker
        // imported, which it stamps with the migration origin.
        let origin = crate::services::artifact_origin::ArtifactOrigin::migration(
            "seeded-by-test",
            Some("https://source.example.test"),
        )
        .to_json();
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, storage_key, content_type, origin) \
             VALUES ($1, $2, $3, $4, $5, $6, 'application/octet-stream', $7)",
        )
        .bind(repo_id)
        .bind(path)
        .bind(path.rsplit('/').next().unwrap_or(path))
        .bind(size)
        .bind(checksum)
        .bind(storage_key)
        .bind(origin)
        .execute(pool)
        .await
        .expect("insert pre-fix artifact row");
    }

    /// End-to-end repair: a pre-#2457 migrated image (bytes at CAS keys,
    /// `artifacts` rows only, zero OCI index rows) becomes resolvable after
    /// `run_repair` — and a second run is a no-op.
    #[tokio::test]
    async fn test_run_repair_registers_pre_fix_migrated_image() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::artifact_service::ArtifactService;
        use crate::storage::StorageBackend;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // #3402: `run_repair` is instance-wide, and every test in this module
        // calls it. Serialize the module so a sibling's repair cannot register
        // or reconcile the rows this test just seeded.
        let _serial = tdh::oci_reindex_serial_lock().await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_id = Uuid::new_v4();
        let repo_key = format!("reidx2457-{}", &repo_id.to_string()[..8]);
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, is_public) \
             VALUES ($1, $2, $2, $3, 'local', 'docker'::repository_format, true)",
        )
        .bind(repo_id)
        .bind(&repo_key)
        .bind(tmp.path().to_str().unwrap())
        .execute(&pool)
        .await
        .expect("insert docker repo");

        let storage =
            crate::storage::filesystem::FilesystemStorage::new(tmp.path().to_str().unwrap());

        // Pre-fix state: config blob + layer blob + manifest, all under CAS
        // keys with only artifacts rows.
        let config_bytes = bytes::Bytes::from_static(b"{\"os\":\"linux\"}");
        let layer_bytes = bytes::Bytes::from_static(b"layer-bytes-reindex");
        let config_hex = sha256_hex_of(&config_bytes);
        let layer_hex = sha256_hex_of(&layer_bytes);
        let manifest = format!(
            "{{\"schemaVersion\":2,\
              \"config\":{{\"size\":{},\"digest\":\"sha256:{}\"}},\
              \"layers\":[{{\"size\":{},\"digest\":\"sha256:{}\"}}]}}",
            config_bytes.len(),
            config_hex,
            layer_bytes.len(),
            layer_hex
        );
        let manifest_bytes = bytes::Bytes::from(manifest);
        let manifest_hex = sha256_hex_of(&manifest_bytes);

        for (bytes, hex, rel_path) in [
            (
                &config_bytes,
                &config_hex,
                format!("hello/latest/sha256__{config_hex}"),
            ),
            (
                &layer_bytes,
                &layer_hex,
                format!("hello/latest/sha256__{layer_hex}"),
            ),
            (
                &manifest_bytes,
                &manifest_hex,
                "hello/latest/manifest.json".to_string(),
            ),
        ] {
            let cas_key = ArtifactService::storage_key_from_checksum(hex);
            storage
                .put(&cas_key, bytes.clone())
                .await
                .expect("seed CAS bytes");
            insert_prefix_artifact(
                &pool,
                repo_id,
                &format!("{repo_key}/{rel_path}"),
                hex,
                &cas_key,
                bytes.len() as i64,
            )
            .await;
        }

        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));

        let stats = run_repair(&pool, registry.clone()).await;
        assert!(
            stats.manifests_registered >= 1,
            "repair must register the seeded manifest, stats: {stats:?}"
        );
        assert!(
            stats.blobs_registered >= 2,
            "repair must register config + layer blobs, stats: {stats:?}"
        );

        // Tag resolves; manifest bytes at the digest-addressed key; blobs
        // registered reusing their existing CAS storage keys.
        let tag: Option<(String,)> = sqlx::query_as(
            "SELECT manifest_digest FROM oci_tags \
             WHERE repository_id = $1 AND name = 'hello' AND tag = 'latest'",
        )
        .bind(repo_id)
        .fetch_optional(&pool)
        .await
        .expect("query oci_tags");
        assert_eq!(
            tag.expect("repaired tag row").0,
            format!("sha256:{manifest_hex}")
        );
        assert!(
            storage
                .exists(&format!("oci-manifests/sha256:{manifest_hex}"))
                .await
                .unwrap(),
            "manifest bytes copied to the digest-addressed key"
        );
        for hex in [&config_hex, &layer_hex] {
            let blob: Option<(String,)> = sqlx::query_as(
                "SELECT storage_key FROM oci_blobs WHERE repository_id = $1 AND digest = $2",
            )
            .bind(repo_id)
            .bind(format!("sha256:{hex}"))
            .fetch_optional(&pool)
            .await
            .expect("query oci_blobs");
            assert_eq!(
                blob.expect("repaired blob row").0,
                ArtifactService::storage_key_from_checksum(hex),
                "blob row must reuse the existing CAS storage key"
            );
        }

        // Second run must be a no-op for this repo (its manifest now has an
        // oci_tags row, so the candidate query no longer matches it). Assert
        // repo-scoped state rather than global stats: the shared test DB may
        // hold unrelated candidates from concurrently running tests.
        let tags_after_first: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM oci_tags WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("count oci_tags after first run");
        let _ = run_repair(&pool, registry).await;
        let tags_after_second: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM oci_tags WHERE repository_id = $1")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .expect("count oci_tags after second run");
        assert_eq!(
            tags_after_first, tags_after_second,
            "re-run must not change this repo's registrations"
        );

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    /// #2457 F2: an image INDEX imported by an older run (index + child
    /// manifest + child blobs all present as `artifacts` rows, no OCI index
    /// rows) must repair to a pullable multi-arch image — the child manifest
    /// resolves by digest and its config blob is registered.
    #[tokio::test]
    async fn test_run_repair_registers_image_index_and_children() {
        use crate::api::handlers::test_db_helpers as tdh;
        use crate::services::artifact_service::ArtifactService;
        use crate::storage::StorageBackend;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // #3402: `run_repair` is instance-wide, and every test in this module
        // calls it. Serialize the module so a sibling's repair cannot register
        // or reconcile the rows this test just seeded.
        let _serial = tdh::oci_reindex_serial_lock().await;

        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_id = Uuid::new_v4();
        let repo_key = format!("reidxidx-{}", &repo_id.to_string()[..8]);
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, is_public) \
             VALUES ($1, $2, $2, $3, 'local', 'docker'::repository_format, true)",
        )
        .bind(repo_id)
        .bind(&repo_key)
        .bind(tmp.path().to_str().unwrap())
        .execute(&pool)
        .await
        .expect("insert docker repo");

        let storage =
            crate::storage::filesystem::FilesystemStorage::new(tmp.path().to_str().unwrap());

        let cfg = bytes::Bytes::from_static(b"{\"arch\":\"amd64\"}");
        let cfg_hex = sha256_hex_of(&cfg);
        let child = format!(
            "{{\"schemaVersion\":2,\"config\":{{\"size\":{},\"digest\":\"sha256:{}\"}},\"layers\":[]}}",
            cfg.len(),
            cfg_hex
        );
        let child_bytes = bytes::Bytes::from(child);
        let child_hex = sha256_hex_of(&child_bytes);
        let index = format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\
              \"manifests\":[{{\"size\":{},\"digest\":\"sha256:{}\",\
              \"platform\":{{\"architecture\":\"amd64\",\"os\":\"linux\"}}}}]}}",
            child_bytes.len(),
            child_hex
        );
        let index_bytes = bytes::Bytes::from(index);
        let index_hex = sha256_hex_of(&index_bytes);

        // Seed pre-fix state: config blob, child manifest (digest folder), and
        // the index tag — all CAS bytes + artifacts rows, no OCI rows.
        for (bytes, hex, rel_path) in [
            (&cfg, &cfg_hex, format!("app/latest/sha256__{cfg_hex}")),
            (
                &child_bytes,
                &child_hex,
                format!("app/sha256__{child_hex}/manifest.json"),
            ),
            (
                &index_bytes,
                &index_hex,
                "app/latest/list.manifest.json".to_string(),
            ),
        ] {
            let cas_key = ArtifactService::storage_key_from_checksum(hex);
            storage
                .put(&cas_key, bytes.clone())
                .await
                .expect("seed CAS");
            insert_prefix_artifact(
                &pool,
                repo_id,
                &format!("{repo_key}/{rel_path}"),
                hex,
                &cas_key,
                bytes.len() as i64,
            )
            .await;
        }

        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let _ = run_repair(&pool, registry).await;

        // Parent index tag registered.
        let parent: Option<(String,)> = sqlx::query_as(
            "SELECT manifest_digest FROM oci_tags WHERE repository_id=$1 AND name='app' AND tag='latest'",
        )
        .bind(repo_id)
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert_eq!(parent.expect("index tag").0, format!("sha256:{index_hex}"));

        // Child manifest resolves by digest + config blob registered.
        let child_tag: Option<(String,)> = sqlx::query_as(
            "SELECT manifest_digest FROM oci_tags WHERE repository_id=$1 AND manifest_digest=$2 LIMIT 1",
        )
        .bind(repo_id)
        .bind(format!("sha256:{child_hex}"))
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert!(child_tag.is_some(), "index child must resolve by digest");
        let child_blob: Option<(String,)> = sqlx::query_as(
            "SELECT storage_key FROM oci_blobs WHERE repository_id=$1 AND digest=$2",
        )
        .bind(repo_id)
        .bind(format!("sha256:{cfg_hex}"))
        .fetch_optional(&pool)
        .await
        .unwrap();
        assert!(child_blob.is_some(), "child config blob must be registered");

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    /// #2457 F3 startup reconciliation: an orphan `oci_tags` row (migrated
    /// manifest whose backing artifact was soft-deleted) is DROPPED, while a
    /// healthy migrated tag in the same repo is left untouched.
    #[tokio::test]
    async fn test_run_repair_drops_orphan_tag_keeps_healthy() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // #3402: `run_repair` is instance-wide, and every test in this module
        // calls it. Serialize the module so a sibling's repair cannot register
        // or reconcile the rows this test just seeded.
        let _serial = tdh::oci_reindex_serial_lock().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let repo_id = Uuid::new_v4();
        let repo_key = format!("reidxorph-{}", &repo_id.to_string()[..8]);
        sqlx::query(
            "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, is_public) \
             VALUES ($1, $2, $2, $3, 'local', 'docker'::repository_format, true)",
        )
        .bind(repo_id)
        .bind(&repo_key)
        .bind(tmp.path().to_str().unwrap())
        .execute(&pool)
        .await
        .expect("insert repo");

        // Healthy migrated tag: live artifacts row + oci_tags.
        let healthy_hex = "a".repeat(64);
        insert_prefix_artifact(
            &pool,
            repo_id,
            &format!("{repo_key}/keep/latest/manifest.json"),
            &healthy_hex,
            "oci-manifests/sha256:keep",
            10,
        )
        .await;
        // Orphan tag: tombstoned artifacts row (is_deleted=true) + oci_tags.
        let orphan_hex = "b".repeat(64);
        insert_prefix_artifact(
            &pool,
            repo_id,
            &format!("{repo_key}/gone/latest/manifest.json"),
            &orphan_hex,
            "oci-manifests/sha256:gone",
            10,
        )
        .await;
        sqlx::query(
            "UPDATE artifacts SET is_deleted=true WHERE repository_id=$1 AND checksum_sha256=$2",
        )
        .bind(repo_id)
        .bind(&orphan_hex)
        .execute(&pool)
        .await
        .unwrap();
        for (name, hex) in [("keep", &healthy_hex), ("gone", &orphan_hex)] {
            sqlx::query(
                "INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, manifest_content_type) \
                 VALUES ($1, $2, 'latest', $3, 'application/vnd.oci.image.manifest.v1+json')",
            )
            .bind(repo_id)
            .bind(name)
            .bind(format!("sha256:{hex}"))
            .execute(&pool)
            .await
            .unwrap();
        }

        let registry = Arc::new(StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));
        let stats = run_repair(&pool, registry).await;
        assert!(
            stats.orphan_tags_reconciled >= 1,
            "orphan tag must be reconciled, stats: {stats:?}"
        );

        let keep: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM oci_tags WHERE repository_id=$1 AND name='keep'")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(keep.0, 1, "healthy migrated tag must be kept");
        let gone: (i64,) =
            sqlx::query_as("SELECT COUNT(*) FROM oci_tags WHERE repository_id=$1 AND name='gone'")
                .bind(repo_id)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(gone.0, 0, "orphan tag must be dropped");

        sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("cleanup repo");
    }

    /// #7159: the hollow check counts hollow tags (not repositories) and skips
    /// Remote repositories, which fetch a missing child manifest or layer from
    /// their upstream on first request.
    #[tokio::test]
    async fn hollow_check_counts_tags_and_skips_remote_repos_7159_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let tmp = tempfile::tempdir().expect("tempdir");
        let suffix = Uuid::new_v4().to_string()[..8].to_string();
        let local_id = Uuid::new_v4();
        let local_key = format!("reidxhollow-local-{suffix}");
        let remote_id = Uuid::new_v4();
        let remote_key = format!("reidxhollow-remote-{suffix}");
        let staging_id = Uuid::new_v4();
        let staging_key = format!("reidxhollow-staging-{suffix}");
        for (id, key, repo_type, upstream) in [
            (local_id, &local_key, "local", None),
            (
                remote_id,
                &remote_key,
                "remote",
                Some("https://registry-1.docker.io"),
            ),
            (staging_id, &staging_key, "staging", None),
        ] {
            sqlx::query(
                "INSERT INTO repositories \
                 (id, key, name, storage_path, repo_type, format, is_public, upstream_url) \
                 VALUES ($1, $2, $2, $3, $4::repository_type, 'docker'::repository_format, true, $5)",
            )
            .bind(id)
            .bind(key)
            .bind(tmp.path().join(key).to_str().unwrap())
            .bind(repo_type)
            .bind(upstream)
            .execute(&pool)
            .await
            .expect("insert repo");
        }

        // The same two hollow tags in each repository: an image manifest whose
        // layer has no oci_blobs row, and an image index whose child manifest
        // is not registered.
        let image = format!("sha256:{}", "c".repeat(64));
        let index = format!("sha256:{}", "d".repeat(64));
        for repo_id in [local_id, remote_id] {
            for (name, digest, media_type) in [
                ("img", &image, "application/vnd.oci.image.manifest.v1+json"),
                ("idx", &index, "application/vnd.oci.image.index.v1+json"),
            ] {
                sqlx::query(
                    "INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, manifest_content_type) \
                     VALUES ($1, $2, 'latest', $3, $4)",
                )
                .bind(repo_id)
                .bind(name)
                .bind(digest)
                .bind(media_type)
                .execute(&pool)
                .await
                .expect("insert tag");
            }
            sqlx::query(
                "INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind) \
                 VALUES ($1, $2, $3, 'layer')",
            )
            .bind(&image)
            .bind(format!("sha256:{}", "e".repeat(64)))
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("insert blob ref");
            sqlx::query(
                "INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id) \
                 VALUES ($1, $2, $3)",
            )
            .bind(&index)
            .bind(format!("sha256:{}", "f".repeat(64)))
            .bind(repo_id)
            .execute(&pool)
            .await
            .expect("insert child ref");
        }

        // A complete tag in the local repository (its one layer is stored) must
        // not be counted, so the local count stays 2: this fails if the hollow
        // predicate is dropped.
        let complete = format!("sha256:{}", "a".repeat(64));
        let stored_layer = format!("sha256:{}", "b".repeat(64));
        sqlx::query(
            "INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, manifest_content_type) \
             VALUES ($1, 'ok', 'latest', $2, 'application/vnd.oci.image.manifest.v1+json')",
        )
        .bind(local_id)
        .bind(&complete)
        .execute(&pool)
        .await
        .expect("insert complete tag");
        sqlx::query(
            "INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind) \
             VALUES ($1, $2, $3, 'layer')",
        )
        .bind(&complete)
        .bind(&stored_layer)
        .bind(local_id)
        .execute(&pool)
        .await
        .expect("insert complete blob ref");
        sqlx::query(
            "INSERT INTO oci_blobs (repository_id, digest, size_bytes, storage_key) \
             VALUES ($1, $2, 1, $3)",
        )
        .bind(local_id)
        .bind(&stored_layer)
        .bind(format!("oci-blobs/{stored_layer}"))
        .execute(&pool)
        .await
        .expect("insert stored layer");
        // One hollow tag in a staging repository: staging is checked like local,
        // so this fails if the filter is narrowed to `repo_type = 'local'`.
        sqlx::query(
            "INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, manifest_content_type) \
             VALUES ($1, 'img', 'latest', $2, 'application/vnd.oci.image.manifest.v1+json')",
        )
        .bind(staging_id)
        .bind(&image)
        .execute(&pool)
        .await
        .expect("insert staging tag");
        sqlx::query(
            "INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind) \
             VALUES ($1, $2, $3, 'layer')",
        )
        .bind(&image)
        .bind(format!("sha256:{}", "e".repeat(64)))
        .bind(staging_id)
        .execute(&pool)
        .await
        .expect("insert staging blob ref");

        let per_repo = hollow_tags_per_repo(&pool).await;
        // The reported total, read while the same rows are seeded.
        let outcome = reconcile_hollow_and_orphan_tags(&pool).await;
        // Clean up before asserting, so a failure does not leave hollow rows
        // behind for the next run.
        for id in [local_id, remote_id, staging_id] {
            sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(id)
                .execute(&pool)
                .await
                .expect("cleanup repo");
        }
        let per_repo = per_repo.expect("hollow query");
        let tags_of = |key: &str| per_repo.iter().find(|(k, _)| k == key).map(|(_, n)| *n);
        assert_eq!(
            tags_of(&local_key),
            Some(2),
            "both hollow tags of the local repository are counted, got {per_repo:?}"
        );
        assert_eq!(
            tags_of(&remote_key),
            None,
            "a Remote fetches what it has not cached; it must not be flagged, got {per_repo:?}"
        );
        assert_eq!(
            tags_of(&staging_key),
            Some(1),
            "a staging repository is checked like a local one, got {per_repo:?}"
        );
        // The summary counts tags: our local repository alone has 2, so the
        // total exceeds the number of flagged repositories (a repository count
        // would equal it).
        let outcome = outcome.expect("reconcile");
        assert!(
            outcome.hollow_tags_flagged > per_repo.len(),
            "hollow_tags_flagged {} must count tags, not the {} repositories",
            outcome.hollow_tags_flagged,
            per_repo.len()
        );
        assert!(
            outcome.hollow_repos.contains(&local_key),
            "{:?}",
            outcome.hollow_repos
        );
        assert!(
            outcome.hollow_repos.contains(&staging_key),
            "{:?}",
            outcome.hollow_repos
        );
        assert!(
            !outcome.hollow_repos.contains(&remote_key),
            "{:?}",
            outcome.hollow_repos
        );
    }

    // --- #4450: a manifest deleted by digest must stay deleted ---------------

    #[test]
    fn digest_delete_sweeps_exactly_the_reindex_candidate_shape() {
        // The by-digest delete and the candidate scan splice the same
        // predicate, so the delete tombstones every row the scan could pick up.
        let shape = reindex_manifest_path_shape_sql!();
        assert!(SELECT_UNREGISTERED_MANIFESTS_SQL.contains(shape));
        assert!(crate::api::handlers::oci_v2::SELECT_DIGEST_MANIFEST_ROWS_SQL.contains(shape));
        // The guard keys on an explicit by-digest tombstone, bounded in time.
        assert!(SELECT_UNREGISTERED_MANIFESTS_SQL
            .contains("d.path LIKE ('%/manifests/sha256:' || a.checksum_sha256)"));
        assert!(SELECT_UNREGISTERED_MANIFESTS_SQL
            .contains("COALESCE(d.deleted_at, d.updated_at) >= a.updated_at"));
    }

    /// #4466: the image a manifest row belongs to, across every layout the
    /// repair understands, with and without the pre-#3533 `<repo_key>/` prefix.
    #[test]
    fn manifest_row_image_names_the_image_of_every_layout() {
        let cases = [
            ("v2/xa/manifests/v1", Some("xa")),
            ("v2/team/xa/manifests/sha256:abc", Some("team/xa")),
            ("v2/-/xa/manifests/v1", Some("xa")),
            ("xa/v1/manifest.json", Some("xa")),
            ("xa/sha256__abc/list.manifest.json", Some("xa")),
            ("rk/v2/xa/manifests/v1", Some("xa")),
            ("rk/xa/v1/manifest.json", Some("xa")),
            ("v2/xa/manifests/manifest.json", Some("xa")),
            ("v2/xa/manifests/list.manifest.json", Some("xa")),
            ("v2/xa/blobs/sha256:abc", None),
            ("readme.txt", None),
        ];
        for (path, want) in cases {
            assert_eq!(manifest_row_image(path, "rk").as_deref(), want, "{path}");
        }
    }

    /// #4466: a by-digest tombstone only keeps rows of its own image out of
    /// the repair; an unclassifiable path keeps the #4450 "deleted stays
    /// deleted" default.
    #[test]
    fn deleted_by_digest_marker_applies_only_to_its_image() {
        let marker = "v2/xa/manifests/sha256:abc";
        assert!(deleted_by_digest_marker_applies(
            "v2/xa/manifests/v1",
            marker,
            "rk"
        ));
        assert!(deleted_by_digest_marker_applies(
            "rk/xa/v1/manifest.json",
            marker,
            "rk"
        ));
        assert!(!deleted_by_digest_marker_applies(
            "v2/xb/manifests/v1",
            marker,
            "rk"
        ));
        assert!(!deleted_by_digest_marker_applies(
            "xb/v1/manifest.json",
            marker,
            "rk"
        ));
        assert!(deleted_by_digest_marker_applies("odd", marker, "rk"));
        assert!(deleted_by_digest_marker_applies(
            "v2/xb/manifests/v1",
            "odd",
            "rk"
        ));
    }

    /// #4466: the by-digest sweep keeps only the rows of the named image.
    #[test]
    fn manifest_rows_of_image_keeps_only_the_named_image() {
        let ids: Vec<Uuid> = (0..4).map(|_| Uuid::new_v4()).collect();
        let rows = vec![
            (ids[0], "v2/xa/manifests/v1".to_string(), "rk".to_string()),
            (ids[1], "v2/xb/manifests/v1".to_string(), "rk".to_string()),
            (
                ids[2],
                "rk/xa/v1/manifest.json".to_string(),
                "rk".to_string(),
            ),
            (
                ids[3],
                "v2/xa/blobs/sha256:abc".to_string(),
                "rk".to_string(),
            ),
        ];
        assert_eq!(
            crate::api::handlers::oci_v2::manifest_rows_of_image(&rows, "xa"),
            vec![ids[0], ids[2]]
        );
        assert_eq!(
            crate::api::handlers::oci_v2::manifest_rows_of_image(&rows, "xb"),
            vec![ids[1]]
        );
    }

    const OCI_MANIFEST_CT: &str = "application/vnd.oci.image.manifest.v1+json";
    const OCI_INDEX_CT: &str = "application/vnd.oci.image.index.v1+json";

    /// A hosted docker repo backed by a temp dir, plus a registry that
    /// resolves it, for the #4450 delete-then-reindex tests.
    struct Rig4450 {
        pool: PgPool,
        repo_id: Uuid,
        repo_key: String,
        _tmp: tempfile::TempDir,
        storage: crate::storage::filesystem::FilesystemStorage,
        registry: Arc<StorageRegistry>,
    }

    impl Rig4450 {
        async fn setup(pool: PgPool, slug: &str) -> Self {
            let tmp = tempfile::tempdir().expect("tempdir");
            let repo_id = Uuid::new_v4();
            let repo_key = format!("{slug}-{}", &repo_id.to_string()[..8]);
            sqlx::query(
                "INSERT INTO repositories (id, key, name, storage_path, repo_type, format, is_public) \
                 VALUES ($1, $2, $2, $3, 'local', 'docker'::repository_format, true)",
            )
            .bind(repo_id)
            .bind(&repo_key)
            .bind(tmp.path().to_str().unwrap())
            .execute(&pool)
            .await
            .expect("insert docker repo");
            let storage =
                crate::storage::filesystem::FilesystemStorage::new(tmp.path().to_str().unwrap());
            let registry = Arc::new(StorageRegistry::new(
                std::collections::HashMap::new(),
                "filesystem".to_string(),
            ));
            Self {
                pool,
                repo_id,
                repo_key,
                _tmp: tmp,
                storage,
                registry,
            }
        }

        /// Exactly what a `docker push` / `skopeo copy` PUT leaves behind: the
        /// body at `oci-manifests/<digest>`, the index rows
        /// (`persist_tag_and_refs`) and the `artifacts` row
        /// (`upsert_manifest_artifact`). Returns the digest.
        async fn push(&self, image: &str, reference: &str, body: &[u8], ct: &str) -> String {
            self.push_with_origin(image, reference, body, ct, None)
                .await
        }

        /// [`Self::push`] as the migration worker writes it (#2457: index rows
        /// and `artifacts` row in one go), with the migration origin the
        /// reindex requires of a repair candidate (#4465).
        async fn push_migrated(
            &self,
            image: &str,
            reference: &str,
            body: &[u8],
            ct: &str,
        ) -> String {
            let origin = crate::services::artifact_origin::ArtifactOrigin::migration(
                &self.repo_key,
                Some("https://source.example.test"),
            )
            .to_json();
            self.push_with_origin(image, reference, body, ct, Some(&origin))
                .await
        }

        async fn push_with_origin(
            &self,
            image: &str,
            reference: &str,
            body: &[u8],
            ct: &str,
            origin: Option<&serde_json::Value>,
        ) -> String {
            use crate::api::handlers::oci_v2 as v2;
            use crate::storage::StorageBackend;
            let digest = crate::api::handlers::oci_digest::compute_sha256(body);
            let key = v2::manifest_storage_key(&digest);
            self.storage
                .put(&key, bytes::Bytes::copy_from_slice(body))
                .await
                .expect("store manifest body");
            let class = v2::classify_manifest(body);
            v2::persist_tag_and_refs(
                &self.pool,
                self.repo_id,
                image,
                reference,
                &digest,
                ct,
                &class,
                body,
            )
            .await
            .expect("persist tag and refs");
            v2::upsert_manifest_artifact(
                &self.pool,
                self.repo_id,
                image,
                reference,
                &digest,
                ct,
                &key,
                body.len() as i64,
                None,
                origin,
            )
            .await
            .expect("upsert manifest artifact");
            digest
        }

        /// What a migration import that was never indexed leaves behind: the
        /// body at `oci-manifests/<digest>` and an `artifacts` row stamped
        /// with the migration origin, but no index rows. Returns the digest.
        async fn push_migrated_unindexed(
            &self,
            image: &str,
            reference: &str,
            body: &[u8],
            ct: &str,
        ) -> String {
            use crate::api::handlers::oci_v2 as v2;
            use crate::storage::StorageBackend;
            let digest = crate::api::handlers::oci_digest::compute_sha256(body);
            let key = v2::manifest_storage_key(&digest);
            self.storage
                .put(&key, bytes::Bytes::copy_from_slice(body))
                .await
                .expect("store manifest body");
            let origin = crate::services::artifact_origin::ArtifactOrigin::migration(
                &self.repo_key,
                Some("https://source.example.test"),
            )
            .to_json();
            v2::upsert_manifest_artifact(
                &self.pool,
                self.repo_id,
                image,
                reference,
                &digest,
                ct,
                &key,
                body.len() as i64,
                None,
                Some(&origin),
            )
            .await
            .expect("upsert migrated manifest artifact");
            digest
        }

        /// The database side of `DELETE /v2/<image>/manifests/<reference>`,
        /// with the scope `handle_delete_manifest` derives from the reference.
        async fn delete(&self, image: &str, reference: &str, digest: &str) {
            use crate::api::handlers::oci_v2 as v2;
            let scope = if reference.starts_with("sha256:") {
                v2::OciIndexDeleteScope::ContentAddressed
            } else {
                v2::OciIndexDeleteScope::NamedReference
            };
            v2::delete_oci_manifest_and_artifacts(
                &self.pool,
                self.repo_id,
                image,
                reference,
                digest,
                scope,
            )
            .await
            .expect("delete manifest");
        }

        /// A backend restart, as far as this repair is concerned.
        async fn restart(&self) -> RepairStats {
            run_repair(&self.pool, self.registry.clone()).await
        }

        async fn count(&self, sql: &'static str, digest: &str) -> i64 {
            sqlx::query_scalar(sql)
                .bind(self.repo_id)
                .bind(digest)
                .fetch_one(&self.pool)
                .await
                .expect("count")
        }

        async fn tags_for(&self, digest: &str) -> i64 {
            self.count(
                "SELECT COUNT(*) FROM oci_tags WHERE repository_id = $1 AND manifest_digest = $2",
                digest,
            )
            .await
        }

        async fn tag(&self, image: &str, tag: &str) -> Option<String> {
            sqlx::query_scalar(
                "SELECT manifest_digest FROM oci_tags \
                 WHERE repository_id = $1 AND name = $2 AND tag = $3",
            )
            .bind(self.repo_id)
            .bind(image)
            .bind(tag)
            .fetch_optional(&self.pool)
            .await
            .expect("tag lookup")
        }

        async fn live_artifacts_for(&self, digest: &str) -> i64 {
            self.count(
                "SELECT COUNT(*) FROM artifacts WHERE repository_id = $1 \
                 AND 'sha256:' || checksum_sha256 = $2 AND is_deleted = false",
                digest,
            )
            .await
        }

        async fn manifest_record(&self, digest: &str) -> i64 {
            self.count(
                "SELECT COUNT(*) FROM oci_manifests WHERE repository_id = $1 AND digest = $2",
                digest,
            )
            .await
        }

        async fn edges_from(&self, parent: &str) -> i64 {
            self.count(
                "SELECT COUNT(*) FROM oci_manifest_refs WHERE repository_id = $1 AND parent_digest = $2",
                parent,
            )
            .await
        }

        async fn teardown(self) {
            sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(self.repo_id)
                .execute(&self.pool)
                .await
                .expect("cleanup repo");
        }
    }

    fn image_manifest_4450(tag: &str) -> Vec<u8> {
        format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"{OCI_MANIFEST_CT}\",\
              \"config\":{{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\
              \"size\":2,\"digest\":\"sha256:{}\"}},\"layers\":[],\
              \"annotations\":{{\"t\":\"{tag}\"}}}}",
            "0".repeat(64)
        )
        .into_bytes()
    }

    fn index_4450(children: &[&str], marker: &str) -> Vec<u8> {
        let entries: Vec<String> = children
            .iter()
            .map(|d| {
                format!(
                    "{{\"mediaType\":\"{OCI_MANIFEST_CT}\",\"size\":10,\"digest\":\"{d}\",\
                      \"platform\":{{\"architecture\":\"amd64\",\"os\":\"linux\"}}}}"
                )
            })
            .collect();
        format!(
            "{{\"schemaVersion\":2,\"mediaType\":\"{OCI_INDEX_CT}\",\"manifests\":[{}],\
              \"annotations\":{{\"m\":\"{marker}\"}}}}",
            entries.join(",")
        )
        .into_bytes()
    }

    /// #4450 repro: a multi-arch index pushed by tag, deleted by digest, then
    /// the backend restarts. Nothing of the index may come back, while a child
    /// manifest still held by ANOTHER tagged index stays fully intact.
    #[tokio::test]
    async fn digest_deleted_index_stays_deleted_after_reindex_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let rig = Rig4450::setup(pool, "reidx4450idx").await;

        // `skopeo copy --all`: children by digest, then the index by tag.
        let child_body = image_manifest_4450("shared-child");
        let child_digest = crate::api::handlers::oci_digest::compute_sha256(&child_body);
        rig.push("multi", &child_digest, &child_body, OCI_MANIFEST_CT)
            .await;
        let doomed = rig
            .push(
                "multi",
                "v1",
                &index_4450(&[&child_digest], "doomed"),
                OCI_INDEX_CT,
            )
            .await;
        // A second tagged index sharing the child keeps it alive.
        let keeper = rig
            .push(
                "multi",
                "v2",
                &index_4450(&[&child_digest], "keeper"),
                OCI_INDEX_CT,
            )
            .await;
        assert_eq!(rig.manifest_record(&doomed).await, 1);
        assert_eq!(rig.edges_from(&doomed).await, 1);

        rig.delete("multi", &doomed, &doomed).await;

        assert_eq!(rig.tags_for(&doomed).await, 0);

        rig.restart().await;

        assert_eq!(rig.tag("multi", "v1").await, None, "v1 must not come back");
        assert_eq!(rig.tags_for(&doomed).await, 0);
        assert_eq!(
            rig.edges_from(&doomed).await,
            0,
            "index edges must stay gone"
        );
        assert_eq!(
            rig.manifest_record(&doomed).await,
            0,
            "oci_manifests row must stay gone"
        );
        assert_eq!(
            rig.live_artifacts_for(&doomed).await,
            0,
            "the by-digest delete must soft-delete the tag's artifacts row \
             (v2/multi/manifests/v1)"
        );

        // The shared child and the other index are untouched.
        assert_eq!(rig.tag("multi", "v2").await.as_deref(), Some(&*keeper));
        assert_eq!(rig.edges_from(&keeper).await, 1);
        assert_eq!(rig.tags_for(&child_digest).await, 1);
        assert_eq!(rig.live_artifacts_for(&child_digest).await, 1);
        assert_eq!(rig.manifest_record(&child_digest).await, 1);

        rig.teardown().await;
    }

    /// The single-manifest (non-index) form of #4450: an image tagged twice
    /// and also pushed by digest, deleted by digest. Every tag goes, every
    /// manifest row for the digest is tombstoned, and a restart revives none.
    #[tokio::test]
    async fn digest_deleted_image_manifest_stays_deleted_after_reindex_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let rig = Rig4450::setup(pool, "reidx4450img").await;

        let body = image_manifest_4450("single");
        let digest = rig.push("app", "v1", &body, OCI_MANIFEST_CT).await;
        rig.push("app", "latest", &body, OCI_MANIFEST_CT).await;
        rig.push("app", &digest, &body, OCI_MANIFEST_CT).await;
        // A different manifest in the same repo is not collateral.
        let other = rig
            .push(
                "app",
                "other",
                &image_manifest_4450("other"),
                OCI_MANIFEST_CT,
            )
            .await;
        assert_eq!(rig.live_artifacts_for(&digest).await, 3);

        rig.delete("app", &digest, &digest).await;
        rig.restart().await;

        assert_eq!(rig.tags_for(&digest).await, 0, "no tag may come back");
        assert_eq!(rig.manifest_record(&digest).await, 0);
        assert_eq!(rig.live_artifacts_for(&digest).await, 0);
        assert_eq!(rig.tag("app", "other").await.as_deref(), Some(&*other));
        assert_eq!(rig.live_artifacts_for(&other).await, 1);

        rig.teardown().await;
    }

    /// The tag-name delete is unchanged by #4450: only the named tag and its
    /// own `artifacts` row go; a sibling tag, the by-digest record and their
    /// rows stay, and a restart neither revives the deleted tag nor drops the
    /// survivors.
    #[tokio::test]
    async fn tag_name_delete_is_unchanged_and_survives_reindex_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let rig = Rig4450::setup(pool, "reidx4450tag").await;

        let body = image_manifest_4450("tagdel");
        let digest = rig.push("app", "v1", &body, OCI_MANIFEST_CT).await;
        rig.push("app", "latest", &body, OCI_MANIFEST_CT).await;

        rig.delete("app", "v1", &digest).await;
        assert_eq!(rig.tag("app", "v1").await, None);
        assert_eq!(
            rig.live_artifacts_for(&digest).await,
            1,
            "only v1's row goes"
        );

        rig.restart().await;

        assert_eq!(rig.tag("app", "v1").await, None, "v1 must not come back");
        assert_eq!(rig.tag("app", "latest").await.as_deref(), Some(&*digest));
        assert_eq!(rig.manifest_record(&digest).await, 1);
        assert_eq!(rig.live_artifacts_for(&digest).await, 1);

        rig.teardown().await;
    }

    /// The reindex side of #4450, on its own: a tag row that a by-digest delete
    /// left live (an older replica during a rolling upgrade, or data from before
    /// the fix) is not re-registered when the manifest's by-digest row is in the
    /// trash. The guard is time-bound: a tag row written AFTER that delete is a
    /// new manifest and is still repaired.
    #[tokio::test]
    async fn reindex_skips_tag_rows_of_a_manifest_deleted_by_digest_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let rig = Rig4450::setup(pool, "reidx4450grd").await;

        // A migrated image (#4465: only imports are repair candidates).
        let body = image_manifest_4450("guard");
        let digest = rig.push_migrated("app", "v1", &body, OCI_MANIFEST_CT).await;
        rig.push_migrated("app", &digest, &body, OCI_MANIFEST_CT)
            .await;
        // The pre-fix delete: index unwound, only the digest-path row tombstoned.
        let mut tx = rig.pool.begin().await.unwrap();
        crate::api::handlers::oci_v2::delete_oci_manifest_content_in_tx(
            &mut tx,
            rig.repo_id,
            "app",
            &digest,
            &digest,
            crate::api::handlers::oci_v2::OciIndexDeleteScope::ContentAddressed,
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true, updated_at = NOW() \
             WHERE repository_id = $1 AND path = $2",
        )
        .bind(rig.repo_id)
        .bind(format!("v2/app/manifests/{digest}"))
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();
        // Make the timing unambiguous: the tag row predates the delete.
        sqlx::query(
            "UPDATE artifacts SET updated_at = NOW() - INTERVAL '1 hour' \
             WHERE repository_id = $1 AND path = 'v2/app/manifests/v1'",
        )
        .bind(rig.repo_id)
        .execute(&rig.pool)
        .await
        .unwrap();
        assert_eq!(
            rig.live_artifacts_for(&digest).await,
            1,
            "the orphan tag row"
        );

        rig.restart().await;
        assert_eq!(rig.tag("app", "v1").await, None, "must not resurrect v1");
        assert_eq!(rig.manifest_record(&digest).await, 0);

        // The same tag row, rewritten after the delete (e.g. a migration that
        // imported the manifest again but failed to index it), is repaired.
        sqlx::query(
            "UPDATE artifacts SET updated_at = NOW() + INTERVAL '1 hour' \
             WHERE repository_id = $1 AND path = 'v2/app/manifests/v1'",
        )
        .bind(rig.repo_id)
        .execute(&rig.pool)
        .await
        .unwrap();
        rig.restart().await;
        assert_eq!(rig.tag("app", "v1").await.as_deref(), Some(&*digest));

        rig.teardown().await;
    }

    /// #4465, the acceptance case: an image pushed ONLY by tag and deleted by
    /// digest on a release before #4450 (or by a not-yet-upgraded replica
    /// during the rollout). That delete unwound the index but left the live
    /// tag row (`v2/<image>/manifests/<tag>`) and wrote no by-digest marker.
    /// The row was written by the native push path (hosted origin), so it is
    /// not a migration import awaiting repair, and the upgrade restart must
    /// leave the image deleted. A genuinely migrated, never-indexed manifest
    /// is still repaired by the same pass.
    #[tokio::test]
    async fn reindex_ignores_natively_pushed_rows_of_a_pre_fix_digest_delete_4465_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let rig = Rig4450::setup(pool, "reidx4465").await;

        let body = image_manifest_4450("tag-only-4465");
        let digest = rig.push("app", "v1", &body, OCI_MANIFEST_CT).await;
        // The pre-#4450 by-digest delete: index unwound, no row tombstoned
        // (a tag-only push has no by-digest row to tombstone).
        let mut tx = rig.pool.begin().await.unwrap();
        crate::api::handlers::oci_v2::delete_oci_manifest_content_in_tx(
            &mut tx,
            rig.repo_id,
            "app",
            &digest,
            &digest,
            crate::api::handlers::oci_v2::OciIndexDeleteScope::ContentAddressed,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(rig.tag("app", "v1").await, None, "precondition: tag gone");
        assert_eq!(rig.live_artifacts_for(&digest).await, 1, "the live tag row");

        // A migrated image the importer stored but never indexed.
        let migrated = image_manifest_4450("migrated-4465");
        let migrated_digest = rig
            .push_migrated_unindexed("imported", "v1", &migrated, OCI_MANIFEST_CT)
            .await;
        assert_eq!(rig.tag("imported", "v1").await, None, "precondition");

        rig.restart().await;
        assert_eq!(
            rig.tag("app", "v1").await,
            None,
            "a natively pushed tag-only image deleted by digest must stay deleted"
        );
        assert_eq!(rig.manifest_record(&digest).await, 0);
        assert_eq!(
            rig.tag("imported", "v1").await.as_deref(),
            Some(&*migrated_digest),
            "a migrated, never-indexed manifest is still repaired"
        );

        rig.teardown().await;
    }

    /// Insert a raw `artifacts` row for the sweep-scope tests; returns its id.
    async fn insert_row_4450(
        pool: &PgPool,
        repo_id: Uuid,
        path: &str,
        hex: &str,
        deleted_at: Option<&str>,
    ) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, checksum_sha256, \
             storage_key, content_type, is_deleted, deleted_at) \
             VALUES ($1, $2, $2, 10, $3, 'oci-manifests/sha256:' || $3, \
             'application/octet-stream', $4::TIMESTAMPTZ IS NOT NULL, $4::TIMESTAMPTZ) \
             RETURNING id",
        )
        .bind(repo_id)
        .bind(path)
        .bind(hex)
        .bind(deleted_at)
        .fetch_one(pool)
        .await
        .expect("insert artifacts row")
    }

    async fn row_state_4450(pool: &PgPool, id: Uuid) -> (bool, Option<String>) {
        sqlx::query_as(
            "SELECT is_deleted, to_char(deleted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') \
             FROM artifacts WHERE id = $1",
        )
        .bind(id)
        .fetch_one(pool)
        .await
        .expect("row state")
    }

    /// The edges of the by-digest sweep: a by-digest delete tombstones older
    /// source-layout `manifest.json` / `list.manifest.json` rows of the named
    /// image for the digest, never touches a non-manifest row with the same
    /// checksum, the same digest under another image name (#4466) or in
    /// ANOTHER repository, and leaves rows already in the trash (and their
    /// `deleted_at`) alone.
    #[tokio::test]
    async fn digest_delete_sweep_scope_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let rig = Rig4450::setup(pool.clone(), "reidx4450scp").await;
        let other_repo = Rig4450::setup(pool.clone(), "reidx4450oth").await;

        let body = image_manifest_4450("scope");
        let digest = rig.push("app", "v1", &body, OCI_MANIFEST_CT).await;
        let hex = digest.strip_prefix("sha256:").unwrap().to_string();
        // The same manifest pushed to a second repository.
        other_repo.push("app", "v1", &body, OCI_MANIFEST_CT).await;

        let legacy = insert_row_4450(&pool, rig.repo_id, "app/v1/manifest.json", &hex, None).await;
        let legacy_list = insert_row_4450(
            &pool,
            rig.repo_id,
            &format!("{}/app/v1/list.manifest.json", rig.repo_key),
            &hex,
            None,
        )
        .await;
        // #4466: the same digest under another image name is not swept.
        let other_image_legacy =
            insert_row_4450(&pool, rig.repo_id, "other/v1/manifest.json", &hex, None).await;
        let blob_shaped = insert_row_4450(
            &pool,
            rig.repo_id,
            &format!("v2/app/blobs/{digest}"),
            &hex,
            None,
        )
        .await;
        let trashed = insert_row_4450(
            &pool,
            rig.repo_id,
            "v2/app/manifests/old",
            &hex,
            Some("2020-01-02T00:00:00Z"),
        )
        .await;

        rig.delete("app", &digest, &digest).await;

        assert!(
            row_state_4450(&pool, legacy).await.0,
            "manifest.json row must be swept"
        );
        assert!(
            row_state_4450(&pool, legacy_list).await.0,
            "list.manifest.json row must be swept"
        );
        assert!(
            !row_state_4450(&pool, blob_shaped).await.0,
            "a non-manifest row with the same checksum must stay live"
        );
        assert!(
            !row_state_4450(&pool, other_image_legacy).await.0,
            "another image's row for the same digest must stay live (#4466)"
        );
        assert_eq!(
            row_state_4450(&pool, trashed).await,
            (true, Some("2020-01-02".to_string())),
            "a row already in the trash keeps its deleted_at"
        );

        // The other repository is untouched.
        assert_eq!(other_repo.tag("app", "v1").await.as_deref(), Some(&*digest));
        assert_eq!(other_repo.live_artifacts_for(&digest).await, 1);
        assert_eq!(other_repo.manifest_record(&digest).await, 1);

        rig.teardown().await;
        other_repo.teardown().await;
    }

    /// The state #4466 requires after `xa@digest` is deleted.
    async fn check_4466(rig: &Rig4450, digest: &str, label: &str) {
        assert_eq!(rig.tag("xa", "v1").await, None, "{label}: xa:v1 goes");
        assert_eq!(rig.tag("xa", digest).await, None, "{label}: xa@digest goes");
        assert_eq!(
            rig.tag("xb", "v1").await.as_deref(),
            Some(digest),
            "{label}: xb:v1 stays"
        );
        assert_eq!(
            rig.tag("xb", digest).await.as_deref(),
            Some(digest),
            "{label}: xb@digest stays"
        );
        assert_eq!(
            rig.live_artifacts_for(digest).await,
            2,
            "{label}: only xb's two rows stay live"
        );
        assert_eq!(rig.manifest_record(digest).await, 1, "{label}");
    }

    /// #4466 repro: the same manifest pushed under two image names in one
    /// repository. `DELETE /v2/<repo>/xa/manifests/<digest>` removes `xa`'s
    /// tags and rows only; `xb:v1` and `xb@digest` stay indexed and live, the
    /// shared index records (`oci_manifests`, blob refs) stay because `xb`
    /// still tags the digest, and a restart changes nothing. If `xb` later
    /// loses its index rows, the tombstone `xa`'s delete left does not stop
    /// the repair from re-registering `xb`.
    #[tokio::test]
    async fn digest_delete_is_scoped_to_the_image_name_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let rig = Rig4450::setup(pool.clone(), "reidx4466").await;

        let body = image_manifest_4450("shared-4466");
        let digest = rig.push("xa", "v1", &body, OCI_MANIFEST_CT).await;
        rig.push("xa", &digest, &body, OCI_MANIFEST_CT).await;
        // xb is a migration import, so it is a repair candidate (#4465) once
        // it loses its index rows below.
        rig.push_migrated("xb", "v1", &body, OCI_MANIFEST_CT).await;
        rig.push_migrated("xb", &digest, &body, OCI_MANIFEST_CT)
            .await;
        let blob_refs = "SELECT COUNT(*) FROM manifest_blob_refs \
                         WHERE repository_id = $1 AND manifest_digest = $2";
        let refs_before = rig.count(blob_refs, &digest).await;
        assert!(refs_before > 0);
        assert_eq!(rig.live_artifacts_for(&digest).await, 4);

        rig.delete("xa", &digest, &digest).await;

        check_4466(&rig, &digest, "after delete").await;
        assert_eq!(rig.count(blob_refs, &digest).await, refs_before);
        rig.restart().await;
        check_4466(&rig, &digest, "after restart").await;

        // xb loses its index rows by some other route; xa's tombstone must not
        // keep the repair from restoring xb.
        sqlx::query("DELETE FROM oci_tags WHERE repository_id = $1 AND name = 'xb'")
            .bind(rig.repo_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE artifacts SET updated_at = NOW() - INTERVAL '1 hour' \
             WHERE repository_id = $1 AND path LIKE 'v2/xb/%' AND is_deleted = false",
        )
        .bind(rig.repo_id)
        .execute(&pool)
        .await
        .unwrap();
        rig.restart().await;
        assert_eq!(rig.tag("xb", "v1").await.as_deref(), Some(&*digest));
        assert_eq!(rig.tag("xa", "v1").await, None, "xa:v1 must not come back");

        rig.teardown().await;
    }

    async fn live_v1_row(rig: &Rig4450, image: &str) -> bool {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM artifacts WHERE repository_id = $1 \
             AND path = $2 AND is_deleted = false)",
        )
        .bind(rig.repo_id)
        .bind(format!("v2/{image}/manifests/v1"))
        .fetch_one(&rig.pool)
        .await
        .expect("row state")
    }

    /// #4466, the exact W4C repro: `xa:v1` and `xb:v1` are the same manifest
    /// pushed BY TAG ONLY (no by-digest row, so no reindex marker is ever
    /// written). `DELETE xa@digest` removes `xa:v1` and its row only; `xb:v1`
    /// and its row, the `oci_manifests` record and the blob refs stay, and a
    /// restart neither drops `xb:v1` nor brings `xa:v1` back.
    #[tokio::test]
    async fn digest_delete_of_tag_only_images_is_scoped_to_the_image_name_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let rig = Rig4450::setup(pool.clone(), "reidx4466t").await;

        let body = image_manifest_4450("tag-only-4466");
        let digest = rig.push("xa", "v1", &body, OCI_MANIFEST_CT).await;
        rig.push("xb", "v1", &body, OCI_MANIFEST_CT).await;
        let blob_refs = "SELECT COUNT(*) FROM manifest_blob_refs \
                         WHERE repository_id = $1 AND manifest_digest = $2";
        let refs_before = rig.count(blob_refs, &digest).await;
        rig.delete("xa", &digest, &digest).await;
        for label in ["after delete", "after restart"] {
            if label == "after restart" {
                rig.restart().await;
            }
            assert_eq!(rig.tag("xa", "v1").await, None, "{label}: xa:v1 goes");
            assert!(!live_v1_row(&rig, "xa").await, "{label}: xa's row goes");
            assert_eq!(
                rig.tag("xb", "v1").await.as_deref(),
                Some(&*digest),
                "{label}: xb:v1 stays"
            );
            assert!(live_v1_row(&rig, "xb").await, "{label}: xb's row stays");
            assert_eq!(rig.manifest_record(&digest).await, 1, "{label}");
            assert_eq!(rig.count(blob_refs, &digest).await, refs_before, "{label}");
        }

        rig.teardown().await;
    }

    /// Current behaviour of the REST/UI delete of a by-digest row
    /// (`repositories::delete_artifact`): one-row semantics, a
    /// `NamedReference` unwind of that row's own index entry, and the
    /// soft-delete of that one row in the same transaction. The sibling tag
    /// stays indexed and live, so the reindex never considers it, even though
    /// the tombstoned digest row is the same marker a `/v2` by-digest delete
    /// leaves. Should the sibling ever lose its index row by another route,
    /// the guard then keeps it from being re-registered (accepted, see #4464).
    #[tokio::test]
    async fn rest_delete_of_digest_row_leaves_marker_and_siblings_indexed_db() {
        use crate::api::handlers::oci_v2 as v2;
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let rig = Rig4450::setup(pool.clone(), "reidx4450rst").await;

        let body = image_manifest_4450("rest");
        let digest = rig.push("app", "v1", &body, OCI_MANIFEST_CT).await;
        rig.push("app", &digest, &body, OCI_MANIFEST_CT).await;
        let hex = digest.strip_prefix("sha256:").unwrap();

        // The REST delete of `v2/app/manifests/<digest>`, step for step.
        let digest_row: Uuid =
            sqlx::query_scalar("SELECT id FROM artifacts WHERE repository_id = $1 AND path = $2")
                .bind(rig.repo_id)
                .bind(format!("v2/app/manifests/{digest}"))
                .fetch_one(&pool)
                .await
                .unwrap();
        let mut tx = pool.begin().await.unwrap();
        let indexed = v2::resolve_indexed_manifest_digest(&mut *tx, rig.repo_id, "app", &digest)
            .await
            .unwrap();
        let unwind = v2::rest_unwind_digest(indexed.as_deref(), hex).expect("owns its index row");
        v2::delete_oci_manifest_content_in_tx(
            &mut tx,
            rig.repo_id,
            "app",
            &digest,
            unwind,
            v2::OciIndexDeleteScope::NamedReference,
        )
        .await
        .unwrap();
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true, updated_at = NOW() \
             WHERE id = $1 AND is_deleted = false",
        )
        .bind(digest_row)
        .execute(&mut *tx)
        .await
        .unwrap();
        tx.commit().await.unwrap();

        rig.restart().await;

        // The marker exists, and the sibling tag is still indexed and live.
        assert!(row_state_4450(&pool, digest_row).await.0);
        assert_eq!(rig.tag("app", &digest).await, None);
        assert_eq!(rig.tag("app", "v1").await.as_deref(), Some(&*digest));
        assert_eq!(rig.live_artifacts_for(&digest).await, 1);
        assert_eq!(rig.manifest_record(&digest).await, 1);

        // If v1 later lost its index row by another route, the marker keeps
        // the reindex from re-registering it.
        sqlx::query("DELETE FROM oci_tags WHERE repository_id = $1 AND tag = 'v1'")
            .bind(rig.repo_id)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE artifacts SET updated_at = NOW() - INTERVAL '1 hour' \
             WHERE repository_id = $1 AND path = 'v2/app/manifests/v1'",
        )
        .bind(rig.repo_id)
        .execute(&pool)
        .await
        .unwrap();
        rig.restart().await;
        assert_eq!(rig.tag("app", "v1").await, None);

        rig.teardown().await;
    }

    // --- #6805: the repair must not move a tag a later push moved -----------

    /// What an import from Artifactory left behind before #2457: the manifest
    /// bytes under their CAS key and a migrated `artifacts` row at the
    /// source-layout path `<image>/<tag>/manifest.json`, with no index rows.
    /// Returns the digest.
    async fn seed_source_layout_migrated_6805(
        rig: &Rig4450,
        image: &str,
        tag: &str,
        body: &[u8],
    ) -> String {
        use crate::services::artifact_service::ArtifactService;
        use crate::storage::StorageBackend;
        let hex = sha256_hex_of(body);
        let cas_key = ArtifactService::storage_key_from_checksum(&hex);
        rig.storage
            .put(&cas_key, bytes::Bytes::copy_from_slice(body))
            .await
            .expect("seed migrated manifest bytes");
        insert_prefix_artifact(
            &rig.pool,
            rig.repo_id,
            &format!("{image}/{tag}/manifest.json"),
            &hex,
            &cas_key,
            body.len() as i64,
        )
        .await;
        format!("sha256:{hex}")
    }

    /// #6805 repro: an image imported from Artifactory (`OLD`, never indexed)
    /// and a newer hosted push of the same tag (`NEW`). No tag names `OLD`,
    /// so it is a repair candidate; the restart must leave the tag on `NEW`,
    /// register `OLD` by digest only, and stay put on the next restart. A
    /// migrated tag that is genuinely missing is still repaired.
    #[tokio::test]
    async fn reindex_keeps_a_newer_hosted_tag_6805_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let rig = Rig4450::setup(pool, "reidx6805").await;

        let old = seed_source_layout_migrated_6805(
            &rig,
            "example",
            "latest",
            &image_manifest_4450("old-from-artifactory"),
        )
        .await;
        let missing = seed_source_layout_migrated_6805(
            &rig,
            "other",
            "v1",
            &image_manifest_4450("other-from-artifactory"),
        )
        .await;
        let new = rig
            .push(
                "example",
                "latest",
                &image_manifest_4450("new-hosted"),
                OCI_MANIFEST_CT,
            )
            .await;
        assert_ne!(old, new);
        assert_eq!(
            rig.tags_for(&old).await,
            0,
            "precondition: OLD is a candidate"
        );

        let stats = rig.restart().await;
        assert_eq!(
            rig.tag("example", "latest").await.as_deref(),
            Some(&*new),
            "the repair moved a newer hosted tag back to the migrated manifest"
        );
        assert!(stats.existing_tags_kept >= 1, "stats: {stats:?}");
        // OLD is registered under its digest, so it is pullable by digest
        // and no longer a candidate.
        assert_eq!(rig.tag("example", &old).await.as_deref(), Some(&*old));
        assert_eq!(rig.manifest_record(&old).await, 1);
        // The genuinely missing migrated tag is still repaired.
        assert_eq!(rig.tag("other", "v1").await.as_deref(), Some(&*missing));

        rig.restart().await;
        assert_eq!(rig.tag("example", "latest").await.as_deref(), Some(&*new));
        assert_eq!(rig.tag("other", "v1").await.as_deref(), Some(&*missing));

        rig.teardown().await;
    }

    /// #6805, with the push overlapping the repair: the tag moves to `NEW`
    /// after the repair selected the migrated `OLD` row but before it writes
    /// the tag. A push that lands after the repair's write moves the tag as
    /// usual.
    #[tokio::test]
    async fn reindex_keeps_a_tag_pushed_during_the_repair_6805_db() {
        use crate::api::handlers::test_db_helpers as tdh;
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let _serial = tdh::oci_reindex_serial_lock().await;
        let rig = Rig4450::setup(pool, "reidx6805race").await;

        let old = seed_source_layout_migrated_6805(
            &rig,
            "example",
            "latest",
            &image_manifest_4450("old-race"),
        )
        .await;
        // The repair scans while the tag does not exist yet...
        let candidates: Vec<RepairCandidate> = select_unregistered_manifests(&rig.pool)
            .await
            .expect("scan candidates")
            .into_iter()
            .filter(|c| c.repository_id == rig.repo_id)
            .collect();
        assert_eq!(candidates.len(), 1, "precondition: OLD is a candidate");

        // ...a push moves the tag to NEW...
        let new = rig
            .push(
                "example",
                "latest",
                &image_manifest_4450("new-race"),
                OCI_MANIFEST_CT,
            )
            .await;

        // ...and the repair then processes the row it selected.
        let counts = process_candidate(&rig.pool, &rig.registry, &candidates[0])
            .await
            .expect("process candidate")
            .expect("candidate registered");
        assert!(counts.kept_existing_tag);
        assert_eq!(
            rig.tag("example", "latest").await.as_deref(),
            Some(&*new),
            "a push overlapping the repair was overwritten"
        );
        assert_eq!(rig.tag("example", &old).await.as_deref(), Some(&*old));

        // A push after the repair moves the tag as before.
        let newer = rig
            .push(
                "example",
                "latest",
                &image_manifest_4450("newer-race"),
                OCI_MANIFEST_CT,
            )
            .await;
        assert_eq!(rig.tag("example", "latest").await.as_deref(), Some(&*newer));

        rig.teardown().await;
    }
}
