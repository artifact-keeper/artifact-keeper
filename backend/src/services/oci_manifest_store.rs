//! The database records of a stored OCI manifest: its tag, the manifests and
//! blobs it references and its `artifacts` row. A push, a migration import, a
//! promotion and the repair jobs all write them here, and a lifecycle sweep
//! removes them here.

use sqlx::PgPool;
use tracing::warn;
use uuid::Uuid;

use crate::error::Result as AppResult;
use crate::formats::oci::{
    blob_refs_to_columns, extract_blob_refs, extract_child_digests, extract_manifest_subject,
    ManifestClass,
};

/// SQL boolean: the parent of the `oci_manifest_refs` edge aliased `$e` is
/// still live in the edge's repository: tagged, or recorded in
/// `oci_manifests` (#1683). One definition for the delete unwind's edge and
/// blob-ref cleanup, so the two cannot disagree about which parents count.
macro_rules! live_parent_sql {
    ($e:literal) => {
        concat!(
            "(EXISTS (SELECT 1 FROM oci_tags lp_t WHERE lp_t.repository_id = ",
            $e,
            ".repository_id AND lp_t.manifest_digest = ",
            $e,
            ".parent_digest) OR EXISTS (SELECT 1 FROM oci_manifests lp_m WHERE lp_m.repository_id = ",
            $e,
            ".repository_id AND lp_m.digest = ",
            $e,
            ".parent_digest))"
        )
    };
}
pub(crate) use live_parent_sql;

/// Insert (parent_digest, child_digest, repository_id) rows into
/// `oci_manifest_refs` for every child of an image index. Idempotent: on
/// conflict the existing row is kept.
///
/// Called inline from `handle_put_manifest` and from the startup
/// backfill. The caller is responsible for verifying that `parent_body`
/// really is an image-index manifest (use [`is_index_content_type`]);
/// passing a regular image manifest just inserts zero rows.
///
/// Performance: the inserts run as a single round-trip via `UNNEST` so a
/// multi-arch push of N platforms costs one DB call, not N. This matters
/// because `handle_put_manifest` calls this synchronously on the request
/// hot path.
pub(crate) async fn record_oci_manifest_refs(
    db: &PgPool,
    repo_id: Uuid,
    parent_digest: &str,
    parent_body: &[u8],
) -> Result<usize, sqlx::Error> {
    let children = extract_child_digests(parent_body);
    if children.is_empty() {
        return Ok(0);
    }
    // Batched insert: expand the child digest array via UNNEST and
    // pair every row with the constant parent_digest / repo_id. One
    // round-trip total. `query_as` over `query!` because sqlx's macro
    // form does not currently type-check `UNNEST` array bindings
    // against the offline metadata cache without explicit casts.
    let res = sqlx::query(
        r#"
        INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id)
        SELECT $1, child, $3
        FROM UNNEST($2::text[]) AS t(child)
        ON CONFLICT (parent_digest, child_digest, repository_id) DO NOTHING
        "#,
    )
    .bind(parent_digest)
    .bind(&children)
    .bind(repo_id)
    .execute(db)
    .await?;
    Ok(res.rows_affected() as usize)
}

/// Insert (manifest_digest, blob_digest, repository_id, kind) rows into
/// `manifest_blob_refs` for every config/layer blob of an image manifest.
/// Idempotent: on conflict the existing row is kept.
///
/// Called inline from `handle_put_manifest` and from the startup backfill.
/// The caller is responsible for verifying that `manifest_body` is a
/// regular image manifest (NOT an image index -- use
/// [`is_index_content_type`]); passing an index body just inserts zero
/// rows because it has no config/layers.
///
/// ADDITIVE ONLY (#1635): this records references so a future GC can judge
/// blob orphanhood safely. It performs no deletion.
///
/// Performance: the inserts run as a single round-trip via `UNNEST` so a
/// manifest with N layers costs one DB call, not N. This matters because
/// `handle_put_manifest` calls this synchronously on the request hot path.
pub async fn record_manifest_blob_refs(
    db: &PgPool,
    repo_id: Uuid,
    manifest_digest: &str,
    manifest_body: &[u8],
) -> Result<usize, sqlx::Error> {
    let refs = extract_blob_refs(manifest_body);
    let (blob_digests, kinds) = match blob_refs_to_columns(&refs) {
        Some(cols) => cols,
        None => return Ok(0),
    };
    let res = sqlx::query(
        r#"
        INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind)
        SELECT $1, blob, $4, knd
        FROM UNNEST($2::text[], $3::text[]) AS t(blob, knd)
        ON CONFLICT (manifest_digest, blob_digest, repository_id) DO NOTHING
        "#,
    )
    .bind(manifest_digest)
    .bind(&blob_digests)
    .bind(&kinds)
    .bind(repo_id)
    .execute(db)
    .await?;
    Ok(res.rows_affected() as usize)
}

/// Atomically upsert the `oci_tags` row for a pushed/cached manifest AND
/// record its blob/child references in a SINGLE database transaction
/// (#1409, review finding 3).
///
/// Why a transaction: previously the tag upsert and the ref recording ran
/// as two separate, non-transactional statements, with ref recording
/// best-effort (warn-on-error, the push/cache still succeeded). That could
/// leave a live tag whose `manifest_blob_refs` / `oci_manifest_refs` rows
/// were missing, which pins the blob-GC readiness gate
/// (`any_live_manifest_missing_refs`) on indefinitely. Wrapping both writes
/// in one transaction makes the invariant atomic: either the tag AND its
/// refs are committed together, or neither is. If the ref insert fails the
/// whole transaction rolls back and the caller fails the push/cache, so a
/// live tag can NEVER be acked without its references.
///
/// Scope of the transaction is deliberately narrow — it wraps ONLY the two
/// DB writes (the `oci_tags` upsert and the single batched ref insert).
/// Manifest classification, blob/manifest storage I/O, and any network I/O
/// happen entirely outside `tx`, so this never holds a transaction open
/// across slow I/O and keeps lock-ordering identical to the rest of the
/// push path (the only rows touched are `oci_tags` for `(repo, name, tag)`
/// and the `*_refs` rows for the new `manifest_digest`).
///
/// On the success path the resulting database state is byte-identical to
/// the previous two-statement form (same upsert SQL, same `UNNEST` ref
/// insert with the same `ON CONFLICT DO NOTHING`). The only behavioural
/// change is in the failure direction: a ref-write error now rolls the tag
/// back and propagates instead of being swallowed by a `warn!`.
///
/// `class` must already be the CONTENT-based classification
/// ([`classify_manifest`]); `Malformed` records no refs (callers reject it
/// before reaching here, but the arm is harmless if hit). `Index` bodies
/// record `oci_manifest_refs` (parent→child edges); `Image` bodies record
/// `manifest_blob_refs` (config + layer edges).
///
/// #1610: the sub-grace-period TOCTOU between a concurrent re-push of an
/// already-existing blob and `run_blob_gc` is closed here for `Image`
/// manifests. Before the `manifest_blob_refs` insert, this transaction takes
/// a `SELECT ... FOR UPDATE` lock on the `oci_blobs` rows for the digests
/// being referenced — the SAME rows GC's [`is_blob_still_orphan`] locks
/// `FOR UPDATE` before deciding to delete. That makes the ref-insert and the
/// GC orphan re-check serialize on those rows: GC either blocks until this
/// push commits (then observes the ref and skips the delete) or this push
/// blocks until GC commits (then GC has already re-checked), so a referenced
/// blob can never be deleted out from under a concurrent push. The lock stays
/// inside the existing narrow tx and adds no network/storage I/O.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_tag_and_refs(
    pool: &PgPool,
    repo_id: Uuid,
    name: &str,
    tag: &str,
    manifest_digest: &str,
    manifest_content_type: &str,
    class: &ManifestClass,
    manifest_body: &[u8],
) -> Result<(), sqlx::Error> {
    let mut tx = pool.begin().await?;
    let moved_from = persist_tag_and_refs_in_tx(
        &mut tx,
        repo_id,
        name,
        tag,
        manifest_digest,
        manifest_content_type,
        class,
        manifest_body,
    )
    .await?;
    tx.commit().await?;
    if let Some(previous) = moved_from {
        crate::services::mcp_packages::record_pin_drift(
            pool,
            repo_id,
            name,
            tag,
            &previous,
            manifest_digest,
        )
        .await;
    }
    Ok(())
}

/// Transaction-participating form of [`persist_tag_and_refs`]. Runs the tag
/// upsert and reference recording against a caller-owned transaction WITHOUT
/// committing, so the caller can bind the registration to a larger atomic
/// unit — e.g. the migration worker registers the `artifacts` row, the tag,
/// and every referenced blob/child manifest in ONE transaction so a migrated
/// tag is never committed without its backing content (#2457). The pool-taking
/// [`persist_tag_and_refs`] is a thin wrapper that begins + commits its own
/// transaction, preserving the live push path's behaviour byte-for-byte.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_tag_and_refs_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    repo_id: Uuid,
    name: &str,
    tag: &str,
    manifest_digest: &str,
    manifest_content_type: &str,
    class: &ManifestClass,
    manifest_body: &[u8],
) -> Result<Option<String>, sqlx::Error> {
    let written = persist_manifest_in_tx(
        tx,
        repo_id,
        name,
        tag,
        manifest_digest,
        manifest_content_type,
        class,
        manifest_body,
        TagWrite::Upsert,
    )
    .await?;
    Ok(written.moved_from)
}

/// How [`persist_manifest_in_tx`] writes the `oci_tags` row for `tag`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TagWrite {
    /// A push: the tag names this manifest from now on, whatever it named
    /// before.
    Upsert,
    /// A repair (#6805): create the tag only if it does not exist yet. A tag
    /// that already names another manifest is left alone, and this manifest
    /// is registered under its digest instead, the way a push by digest
    /// records it, so it stays pullable by digest under this image.
    KeepExisting,
}

/// Result of [`persist_manifest_in_tx`].
#[derive(Debug, Default)]
struct PersistedManifest {
    /// As [`upsert_tag_returning_moved_from`]: the digest the written tag
    /// named before when the write changed it, `Some("")` for a new tag.
    moved_from: Option<String>,
    /// [`TagWrite::KeepExisting`] only: the other digest the tag already
    /// named, which this write left in place.
    kept_digest: Option<String>,
}

/// [`persist_tag_and_refs`] for a repair (#6805): writes the manifest's refs
/// and records, and creates `tag` only when no `oci_tags` row exists for it.
/// When the tag already names another manifest (a newer push, or one that
/// lands while the repair runs), that mapping is kept and this manifest is
/// registered under its digest instead. Returns the digest the tag kept, or
/// `None` when this manifest now holds the tag.
///
/// The `INSERT ... ON CONFLICT DO NOTHING` serializes against a concurrent
/// push's upsert on the `oci_tags` unique key, so whichever order they run
/// in, the push's mapping survives.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn persist_tag_if_absent_and_refs(
    pool: &PgPool,
    repo_id: Uuid,
    name: &str,
    tag: &str,
    manifest_digest: &str,
    manifest_content_type: &str,
    class: &ManifestClass,
    manifest_body: &[u8],
) -> Result<Option<String>, sqlx::Error> {
    let mut tx = pool.begin().await?;
    let written = persist_manifest_in_tx(
        &mut tx,
        repo_id,
        name,
        tag,
        manifest_digest,
        manifest_content_type,
        class,
        manifest_body,
        TagWrite::KeepExisting,
    )
    .await?;
    tx.commit().await?;
    if let Some(previous) = written.moved_from {
        // The reference actually written: `tag`, or the digest when the tag
        // was kept.
        let reference = if written.kept_digest.is_some() {
            manifest_digest
        } else {
            tag
        };
        crate::services::mcp_packages::record_pin_drift(
            pool,
            repo_id,
            name,
            reference,
            &previous,
            manifest_digest,
        )
        .await;
    }
    Ok(written.kept_digest)
}

/// Create the `oci_tags` row for `tag` unless one exists. Returns `Ok(None)`
/// when this call created it, `Ok(Some(digest))` with the digest the
/// existing row names otherwise (empty if it vanished in between).
async fn insert_tag_if_absent(
    conn: &mut sqlx::PgConnection,
    repo_id: Uuid,
    name: &str,
    tag: &str,
    manifest_digest: &str,
    manifest_content_type: &str,
) -> Result<Option<String>, sqlx::Error> {
    let inserted: Option<i32> = sqlx::query_scalar(
        r#"INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, manifest_content_type)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (repository_id, name, tag) DO NOTHING
           RETURNING 1"#,
    )
    .bind(repo_id)
    .bind(name)
    .bind(tag)
    .bind(manifest_digest)
    .bind(manifest_content_type)
    .fetch_optional(&mut *conn)
    .await?;
    if inserted.is_some() {
        return Ok(None);
    }
    let existing: Option<String> = sqlx::query_scalar(
        "SELECT manifest_digest FROM oci_tags \
         WHERE repository_id = $1 AND name = $2 AND tag = $3",
    )
    .bind(repo_id)
    .bind(name)
    .bind(tag)
    .fetch_optional(&mut *conn)
    .await?;
    Ok(Some(existing.unwrap_or_default()))
}

#[allow(clippy::too_many_arguments)]
async fn persist_manifest_in_tx(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    repo_id: Uuid,
    name: &str,
    tag: &str,
    manifest_digest: &str,
    manifest_content_type: &str,
    class: &ManifestClass,
    manifest_body: &[u8],
    tag_write: TagWrite,
) -> Result<PersistedManifest, sqlx::Error> {
    // 0. #6581: the per-(repository, digest) manifest lock on this manifest
    //    and, for an index, its children, before any index write, so a
    //    lifecycle unwind of the same digests either sees this push's rows
    //    (it waits for the commit) or finishes before they are written.
    let mut locked = vec![manifest_digest.to_string()];
    if matches!(class, ManifestClass::Index) {
        locked.extend(extract_child_digests(manifest_body));
    }
    crate::services::oci_manifests::lock_digests_in_tx(tx, repo_id, &locked).await?;

    // 1. Tag upsert (identical SQL/semantics to the previous standalone form),
    //    returning the digest the tag named before when it moved (#5253: an
    //    MCP server version may have pinned the old digest; the caller audits
    //    the drift after its commit).
    //    #6805: a repair (`KeepExisting`) never moves an existing tag.
    let mut written = PersistedManifest::default();
    match tag_write {
        TagWrite::Upsert => {
            written.moved_from = upsert_tag_returning_moved_from(
                tx,
                repo_id,
                name,
                tag,
                manifest_digest,
                manifest_content_type,
            )
            .await?;
        }
        TagWrite::KeepExisting => {
            match insert_tag_if_absent(
                tx,
                repo_id,
                name,
                tag,
                manifest_digest,
                manifest_content_type,
            )
            .await?
            {
                // Created: a new tag, as the upsert reports it.
                None => written.moved_from = Some(String::new()),
                Some(existing) if existing == manifest_digest => {}
                Some(existing) => {
                    written.moved_from = upsert_tag_returning_moved_from(
                        tx,
                        repo_id,
                        name,
                        manifest_digest,
                        manifest_digest,
                        manifest_content_type,
                    )
                    .await?;
                    written.kept_digest = Some(existing);
                }
            }
        }
    }

    // 2. Reference recording, in the SAME transaction. A failure here rolls
    //    the tag back when `tx` is dropped without a commit.
    match class {
        ManifestClass::Index => {
            let children = extract_child_digests(manifest_body);
            if !children.is_empty() {
                sqlx::query(
                    r#"
                    INSERT INTO oci_manifest_refs (parent_digest, child_digest, repository_id)
                    SELECT $1, child, $3
                    FROM UNNEST($2::text[]) AS t(child)
                    ON CONFLICT (parent_digest, child_digest, repository_id) DO NOTHING
                    "#,
                )
                .bind(manifest_digest)
                .bind(&children)
                .bind(repo_id)
                .execute(&mut **tx)
                .await?;
            }
        }
        ManifestClass::Image => {
            let refs = extract_blob_refs(manifest_body);
            if let Some((blob_digests, kinds)) = blob_refs_to_columns(&refs) {
                // 2a. (#1610) Serialize this ref-insert against blob GC's
                //     orphan re-check. Lock the `oci_blobs` rows for the
                //     digests we are about to reference, taking the SAME
                //     `FOR UPDATE` lock that `is_blob_still_orphan` acquires
                //     before it decides to delete. Without this, GC can lock
                //     the row, observe zero refs, and delete the blob while
                //     this transaction inserts a live ref — a
                //     deleted-but-referenced blob (broken pull). With it, the
                //     two transactions serialize on the same rows: GC either
                //     blocks until we commit (then sees the ref and skips the
                //     delete) or we block until GC commits (then GC has
                //     already re-checked). Either way the referenced blob
                //     survives. This is a pure lock acquisition on rows we
                //     already touch — no network/storage I/O is added to the
                //     transaction, so the narrow tx scope is preserved.
                sqlx::query(
                    r#"
                    SELECT id
                    FROM oci_blobs
                    WHERE repository_id = $1 AND digest = ANY($2)
                    FOR UPDATE
                    "#,
                )
                .bind(repo_id)
                .bind(&blob_digests)
                .fetch_all(&mut **tx)
                .await?;

                // 2b. (#1660) Resurrect any of these blobs that blob GC has
                //     marked `pending_delete_at`. We already hold the same
                //     `FOR UPDATE` lock GC's mark/sweep takes, so clearing the
                //     marker here strictly serializes against GC: either we
                //     clear it before GC's sweep re-check (sweep then skips the
                //     now-referenced blob) or GC's mark runs first and we clear
                //     it under the lock we now hold. A blob that is being
                //     re-referenced by this live push must not be swept, so the
                //     marker is dropped. No-op for the common case (marker
                //     already NULL) and adds no storage I/O to the tx.
                sqlx::query(
                    r#"
                    UPDATE oci_blobs
                    SET pending_delete_at = NULL
                    WHERE repository_id = $1
                      AND digest = ANY($2)
                      AND pending_delete_at IS NOT NULL
                    "#,
                )
                .bind(repo_id)
                .bind(&blob_digests)
                .execute(&mut **tx)
                .await?;

                sqlx::query(
                    r#"
                    INSERT INTO manifest_blob_refs (manifest_digest, blob_digest, repository_id, kind)
                    SELECT $1, blob, $4, knd
                    FROM UNNEST($2::text[], $3::text[]) AS t(blob, knd)
                    ON CONFLICT (manifest_digest, blob_digest, repository_id) DO NOTHING
                    "#,
                )
                .bind(manifest_digest)
                .bind(&blob_digests)
                .bind(&kinds)
                .bind(repo_id)
                .execute(&mut **tx)
                .await?;
            }
        }
        ManifestClass::Malformed => {}
    }

    // 3. Referrers subject edge (#3108), in the SAME transaction. Both image
    //    and index manifests may carry a `subject`, so this runs for either
    //    class. Content-addressing makes the upsert idempotent: the same
    //    digest is the same bytes, hence the same subject.
    if let Some(subject) = extract_manifest_subject(manifest_body, manifest_content_type) {
        sqlx::query(
            r#"
            INSERT INTO oci_manifest_subjects
                (repository_id, manifest_digest, subject_digest, media_type,
                 artifact_type, size_bytes, annotations)
            VALUES ($1, $2, $3, $4, $5, $6, $7)
            ON CONFLICT (repository_id, manifest_digest) DO NOTHING
            "#,
        )
        .bind(repo_id)
        .bind(manifest_digest)
        .bind(&subject.subject_digest)
        .bind(&subject.media_type)
        .bind(&subject.artifact_type)
        .bind(manifest_body.len() as i64)
        .bind(&subject.annotations)
        .execute(&mut **tx)
        .await?;
    }

    // 4. First-class manifest existence record (#1683 / #4433), in the SAME
    //    transaction, so a manifest the registry acknowledged always has its
    //    `oci_manifests` row and a rolled-back commit leaves none. Write-only
    //    for now: no reader consults the table yet.
    crate::services::oci_manifests::upsert_in_tx(
        tx,
        repo_id,
        manifest_digest,
        &crate::services::oci_manifests::ManifestRecord::from_body(
            manifest_content_type,
            manifest_body,
        ),
    )
    .await?;

    // 5. #5793: the image now holds the manifest. The link outlives a tag
    //    overwrite, so the old digest stays pullable under this image
    //    (#1681) but under no other name. A repository whose first manifest
    //    this is has nothing to backfill and is scoped from now on.
    crate::services::oci_image_scope::link_manifest(&mut **tx, repo_id, name, manifest_digest)
        .await?;
    crate::services::oci_image_scope::mark_if_new_in_tx(tx, repo_id, manifest_digest).await?;

    Ok(written)
}

/// The `oci_tags` upsert every tag write shares, returning the digest the tag
/// named before when this write changed what it names: `Some("")` for a tag
/// that did not exist, `None` for a re-push of the same digest. One
/// statement: the CTE reads the pre-upsert row.
pub(crate) async fn upsert_tag_returning_moved_from(
    conn: &mut sqlx::PgConnection,
    repo_id: Uuid,
    name: &str,
    tag: &str,
    manifest_digest: &str,
    manifest_content_type: &str,
) -> Result<Option<String>, sqlx::Error> {
    let previous: Option<String> = sqlx::query_scalar(
        r#"WITH prev AS (
               SELECT manifest_digest FROM oci_tags
               WHERE repository_id = $1 AND name = $2 AND tag = $3
           )
           INSERT INTO oci_tags (repository_id, name, tag, manifest_digest, manifest_content_type)
           VALUES ($1, $2, $3, $4, $5)
           ON CONFLICT (repository_id, name, tag) DO UPDATE SET
             manifest_digest = EXCLUDED.manifest_digest,
             manifest_content_type = EXCLUDED.manifest_content_type,
             updated_at = NOW()
           RETURNING (SELECT manifest_digest FROM prev)"#,
    )
    .bind(repo_id)
    .bind(name)
    .bind(tag)
    .bind(manifest_digest)
    .bind(manifest_content_type)
    .fetch_one(conn)
    .await?;
    Ok(match previous {
        Some(p) if p == manifest_digest => None,
        Some(p) => Some(p),
        // A new tag (or one re-pushed after a delete): a pin may still name
        // it, so the caller checks; the empty string marks "no previous".
        None => Some(String::new()),
    })
}

/// Sum of the artifact sizes recorded for an index manifest's child
/// manifests, used to size the packages-catalog row for a multi-arch tag.
///
/// An image index carries no `config`/`layers` of its own, so the size
/// computed from its body is ~0; the meaningful number is the sum over the
/// child image manifests it references (`docker push` uploads those first,
/// so their `artifacts` rows exist by the time the index is tagged). Same
/// join the `docker_tag` grouping endpoint uses (`fetch_index_child_sizes`
/// in repositories.rs). Best-effort: sizing must not fail the push.
///
/// Each child counts once (#6845): every image name holding the child has
/// its own `artifacts` row with the same checksum.
pub(crate) async fn index_child_artifact_size_sum(
    db: &PgPool,
    repo_id: Uuid,
    parent_digest: &str,
) -> i64 {
    sqlx::query_scalar::<_, i64>(
        r#"SELECT COALESCE(SUM(c.size_bytes), 0)::BIGINT
           FROM (
               SELECT MAX(a.size_bytes) AS size_bytes
               FROM oci_manifest_refs r
               JOIN artifacts a
                 ON a.repository_id = r.repository_id
                AND a.checksum_sha256 = REPLACE(r.child_digest, 'sha256:', '')
                AND a.is_deleted = false
               WHERE r.repository_id = $1
                 AND r.parent_digest = $2
               GROUP BY r.child_digest
           ) c"#,
    )
    .bind(repo_id)
    .bind(parent_digest)
    .fetch_one(db)
    .await
    .unwrap_or_else(|e| {
        warn!("Failed to sum child manifest sizes for {parent_digest}: {e}");
        0
    })
}

/// Upsert the `artifacts` row that makes a Docker/OCI manifest visible to the
/// subsystems that enumerate the `artifacts` table (UI/download, GC, quota,
/// scanning).
///
/// This is the single source of truth for a manifest's `artifacts` row. Two
/// callers share it so a migrated manifest is enumerated identically to a
/// natively-pushed one:
///   * the live manifest-PUT path ([`handle_put_manifest`]) records the tag or
///     by-digest manifest a client pushes;
///   * the migration referenced-content walk
///     ([`crate::services::oci_referenced_content`]) records the by-digest
///     *child* manifests of a migrated multi-arch index. A native `docker push`
///     writes one `artifacts` row per manifest, but the importer previously
///     registered only the OCI index tables for those children, so GC / quota /
///     scanning under-counted them (#2576).
///
/// The row is keyed on `(repository_id, path)` with `path =
/// v2/<image>/manifests/<reference>` (the reference is the digest for a
/// by-digest child), so a re-push / re-migration upserts in place instead of
/// duplicating. Returns the artifact id.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn upsert_manifest_artifact<'e, E>(
    executor: E,
    repo_id: Uuid,
    image: &str,
    reference: &str,
    digest: &str,
    content_type: &str,
    storage_key: &str,
    total_size: i64,
    uploaded_by: Option<Uuid>,
    // #4050: an explicit origin for ingests that know better than the
    // repository-row default the fill trigger derives — the migration worker
    // names the source system the manifest was imported from. Live pushes
    // pass `None` and the trigger stamps the hosted origin. The ON CONFLICT
    // refresh deliberately never touches origin: it is immutable once
    // recorded, enforced by the `artifacts_origin_immutable` trigger.
    origin: Option<&serde_json::Value>,
) -> Result<Uuid, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let artifact_path = format!("v2/{}/manifests/{}", image, reference);
    let artifact_name = format!("{}:{}", image, reference);
    let checksum = digest.strip_prefix("sha256:").unwrap_or(digest);
    // #4725: deliberately NOT queued for peer push sync here, unlike the other
    // native-format upload handlers. Layer blobs live in `oci_blobs`, not
    // `artifacts`, so the artifact-driven sync worker can only ever transfer
    // the manifest bytes. A peer that received the manifest alone would serve
    // an image whose blobs 404 — worse than having nothing. Replicating an
    // image needs a blob-aware transfer (manifest + its blob closure), which
    // is a separate design from this artifact-row fan-out.
    // NO-SCAN-ON-UPLOAD: the gate checks each handler that calls this instead.
    // NO-QUOTA-ADMISSION: a manifest row records the image size, whose bytes
    // are admitted blob by blob; the usage ledger excludes `oci-manifests/%`
    // rows (#4545, migration 288), so the row adds 0 (a push, a migration
    // import and a reindex all land here).
    //
    // #5457: a tag move rewrites this row in place. Its hold described the
    // bytes the tag named, so the leading CTE carries it to their
    // digest-path row and the update below clears it from the rewritten row
    // (kept when the bytes are unchanged).
    sqlx::query_scalar(concat!(
        crate::services::oci_manifests::carry_moved_hold_cte!(),
        r#"INSERT INTO artifacts (repository_id, path, name, version, size_bytes, checksum_sha256, content_type, storage_key, uploaded_by, origin)
           SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10
           WHERE (SELECT COUNT(*) FROM carried) >= 0
           ON CONFLICT (repository_id, path) DO UPDATE SET
             version = EXCLUDED.version,
             size_bytes = EXCLUDED.size_bytes,
             checksum_sha256 = EXCLUDED.checksum_sha256,
             content_type = EXCLUDED.content_type,
             storage_key = EXCLUDED.storage_key,
             uploaded_by = EXCLUDED.uploaded_by,
             quarantine_status = CASE WHEN artifacts.checksum_sha256 = EXCLUDED.checksum_sha256
                                      THEN artifacts.quarantine_status END,
             quarantine_until = CASE WHEN artifacts.checksum_sha256 = EXCLUDED.checksum_sha256
                                     THEN artifacts.quarantine_until END,
             quarantine_reason = CASE WHEN artifacts.checksum_sha256 = EXCLUDED.checksum_sha256
                                      THEN artifacts.quarantine_reason END,
             quarantine_source = CASE WHEN artifacts.checksum_sha256 = EXCLUDED.checksum_sha256
                                      THEN artifacts.quarantine_source END,
             is_deleted = false,
             updated_at = NOW()
           RETURNING id"#,
    ))
    .bind(repo_id)
    .bind(artifact_path)
    .bind(artifact_name)
    .bind(Some(reference))
    .bind(total_size)
    .bind(checksum)
    .bind(content_type)
    .bind(storage_key)
    .bind(uploaded_by)
    .bind(origin)
    // $11: the image name the carried digest-path row is written under.
    .bind(image)
    .fetch_one(executor)
    .await
}

/// The manifest digests whose `artifacts` rows the lifecycle sweep of
/// repository `$1` stamped `deleted_at = $2` and that the OCI index still
/// records (a non-OCI repository, or a manifest with nothing left to unwind,
/// yields nothing), indexes first (a manifest that is the parent of an
/// `oci_manifest_refs` edge), so a child is unwound after the index that held
/// it. Same manifest path shape as the reindex scan.
const SWEPT_MANIFEST_DIGESTS_SQL: &str = concat!(
    r#"
    SELECT d.digest
    FROM (
        SELECT DISTINCT 'sha256:' || a.checksum_sha256::text AS digest
        FROM artifacts a
        WHERE a.repository_id = $1
          AND a.is_deleted = true
          AND a.deleted_at = $2
          AND "#,
    crate::services::oci_migration_reindex::reindex_manifest_path_shape_sql!(),
    r#"
    ) d
    WHERE EXISTS (SELECT 1 FROM oci_manifests om
                  WHERE om.repository_id = $1 AND om.digest = d.digest)
       OR EXISTS (SELECT 1 FROM manifest_blob_refs mbr
                  WHERE mbr.repository_id = $1 AND mbr.manifest_digest = d.digest)
       OR EXISTS (SELECT 1 FROM oci_manifest_refs omr
                  WHERE omr.repository_id = $1
                    AND (omr.parent_digest = d.digest OR omr.child_digest = d.digest))
       OR EXISTS (SELECT 1 FROM oci_manifest_subjects s
                  WHERE s.repository_id = $1 AND s.manifest_digest = d.digest)
    ORDER BY EXISTS (
        SELECT 1 FROM oci_manifest_refs omr
        WHERE omr.repository_id = $1 AND omr.parent_digest = d.digest
    ) DESC, d.digest
    "#
);

/// The digests of `$2` that repository `$1` no longer holds after a sweep: no
/// tag (any image name) names it, and no live `artifacts` row stores it (by
/// checksum, which covers a pre-#2457 migrated row at a generic CAS key, or
/// by the canonical `oci-manifests/<digest>` key). The same two tests the
/// sweep's `oci_tags` cascade applies (#1682, #3732), so the unwind never
/// touches a manifest the cascade kept.
const SWEPT_MANIFESTS_UNHELD_SQL: &str = r#"
    SELECT t.d
    FROM UNNEST($2::text[]) AS t(d)
    WHERE NOT EXISTS (
        SELECT 1 FROM oci_tags ot
        WHERE ot.repository_id = $1 AND ot.manifest_digest = t.d
    ) AND NOT EXISTS (
        SELECT 1 FROM artifacts a
        WHERE a.repository_id = $1
          AND a.is_deleted = false
          AND (
              a.checksum_sha256 = SUBSTRING(t.d FROM 8)::bpchar
              OR a.storage_key = 'oci-manifests/' || t.d
          )
    )
"#;

/// [`clear_repo_manifest_refs`] for every digest of `$2` at once: an edge
/// naming one of them as the PARENT goes unless that parent is itself a live
/// child, an edge naming one as the CHILD goes unless its parent is live.
const UNWIND_MANIFEST_REFS_SQL: &str = concat!(
    r#"
    DELETE FROM oci_manifest_refs omr
    WHERE omr.repository_id = $1
      AND (
        (
          omr.parent_digest = ANY($2)
          AND NOT EXISTS (
            SELECT 1 FROM oci_manifest_refs up
            WHERE up.repository_id = $1
              AND up.child_digest = omr.parent_digest
              AND "#,
    live_parent_sql!("up"),
    r#"
          )
        )
        OR (
          omr.child_digest = ANY($2)
          AND NOT "#,
    live_parent_sql!("omr"),
    r#"
        )
      )
    "#
);

/// [`delete_manifest_blob_refs`] for every digest of `$2` at once. Runs after
/// [`UNWIND_MANIFEST_REFS_SQL`], so a child whose index goes in the same
/// chunk is no longer protected by that index's edge.
const UNWIND_MANIFEST_BLOB_REFS_SQL: &str = concat!(
    r#"
    DELETE FROM manifest_blob_refs mbr
    WHERE mbr.repository_id = $1
      AND mbr.manifest_digest = ANY($2)
      AND NOT EXISTS (
        SELECT 1 FROM oci_manifest_refs omr
        WHERE omr.repository_id = $1
          AND omr.child_digest = mbr.manifest_digest
          AND "#,
    live_parent_sql!("omr"),
    r#"
      )
    "#
);

/// Digests unwound per transaction by [`unwind_swept_manifests`]. Each
/// chunk's transaction holds one advisory lock per digest, so up to this many
/// at once: within Postgres's default shared lock table
/// (`max_locks_per_transaction` 64 x `max_connections` 100 slots), but a
/// deployment that lowered either, or runs many sweeps in parallel, may need
/// to raise `max_locks_per_transaction`.
const UNWIND_CHUNK: usize = 500;

/// Passes of [`unwind_swept_manifests`] over the records an earlier pass kept
/// (a child whose index was in a later chunk, or a deeper index level).
const UNWIND_MAX_PASSES: usize = 8;

/// What [`unwind_swept_manifests`] did, for logs and tests.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SweptUnwind {
    /// Swept digests no longer held whose edges were cleared.
    pub manifests: usize,
    /// `oci_manifests` records removed.
    pub records_removed: u64,
    /// Records kept because a live index still references the manifest.
    pub records_kept: usize,
}

/// The rest of the OCI index unwind for the manifests a lifecycle sweep of
/// `repo_id` trashed in its transaction stamped `deleted_at` (#6581, from
/// #6489). The sweep's cascade already removed their `oci_tags` rows and the
/// image links. This removes what a REST or `/v2` delete
/// ([`delete_oci_manifest_content_in_tx`]) removes once the last tag is gone:
/// the ref, blob-ref and subject edges and the `oci_manifests` record, which
/// stays only for a child a live index still references.
///
/// Without it the record kept the swept manifest out of the storage GC's
/// orphan set (arm 2 of its predicate), and an index's record kept its
/// children's blob refs, until the reconcile (every 6 h by default) retired
/// it.
///
/// Set-based, [`UNWIND_CHUNK`] digests per transaction, a fixed number of
/// statements each. Each transaction first takes the per-(repository,
/// digest) manifest lock ([`crate::services::oci_manifests::lock_digests_in_tx`])
/// that a push takes before its first index write, then the `oci_manifests`
/// row locks (#4449), and only then reads which digests are still held
/// ([`SWEPT_MANIFESTS_UNHELD_SQL`]). A concurrent re-push therefore either
/// committed first, and its tag keeps the manifest, or writes all its rows
/// after this commit. Records kept because their parent index went in a
/// later chunk get another pass, up to [`UNWIND_MAX_PASSES`]. A chunk that
/// fails is logged and skipped; the reconcile is the backstop for it.
pub(crate) async fn unwind_swept_manifests(
    db: &PgPool,
    repo_id: Uuid,
    deleted_at: chrono::DateTime<chrono::Utc>,
) -> Result<SweptUnwind, sqlx::Error> {
    let mut pending: Vec<String> = sqlx::query_scalar(SWEPT_MANIFEST_DIGESTS_SQL)
        .bind(repo_id)
        .bind(deleted_at)
        .fetch_all(db)
        .await?;
    let mut out = SweptUnwind::default();
    for pass in 0..UNWIND_MAX_PASSES {
        let mut kept = Vec::new();
        let mut removed = 0;
        for chunk in pending.chunks(UNWIND_CHUNK) {
            match unwind_swept_chunk(db, repo_id, chunk).await {
                Ok((unwound, n, k)) => {
                    if pass == 0 {
                        out.manifests += unwound;
                    }
                    removed += n;
                    kept.extend(k);
                }
                Err(e) => tracing::warn!(
                    repository_id = %repo_id,
                    digests = chunk.len(),
                    error = %e,
                    "Lifecycle: failed to unwind swept manifests' OCI index rows; the reconcile retires them later"
                ),
            }
        }
        out.records_removed += removed;
        out.records_kept = kept.len();
        if kept.is_empty() || removed == 0 {
            break;
        }
        pending = kept;
    }
    Ok(out)
}

/// One transaction of [`unwind_swept_manifests`] over `digests`: returns how
/// many were no longer held, how many records it removed, and the digests
/// whose record it kept.
async fn unwind_swept_chunk(
    db: &PgPool,
    repo_id: Uuid,
    digests: &[String],
) -> Result<(usize, u64, Vec<String>), sqlx::Error> {
    let mut tx = db.begin().await?;
    crate::services::oci_manifests::lock_digests_in_tx(&mut tx, repo_id, digests).await?;
    sqlx::query(
        "SELECT 1 FROM oci_manifests WHERE repository_id = $1 AND digest = ANY($2) \
         ORDER BY digest FOR UPDATE",
    )
    .bind(repo_id)
    .bind(digests)
    .execute(&mut *tx)
    .await?;
    let unheld: Vec<String> = sqlx::query_scalar(SWEPT_MANIFESTS_UNHELD_SQL)
        .bind(repo_id)
        .bind(digests)
        .fetch_all(&mut *tx)
        .await?;
    if unheld.is_empty() {
        tx.commit().await?;
        return Ok((0, 0, Vec::new()));
    }
    for sql in [
        UNWIND_MANIFEST_REFS_SQL,
        UNWIND_MANIFEST_BLOB_REFS_SQL,
        "DELETE FROM oci_manifest_subjects WHERE repository_id = $1 AND manifest_digest = ANY($2)",
    ] {
        sqlx::query(sql)
            .bind(repo_id)
            .bind(&unheld)
            .execute(&mut *tx)
            .await?;
    }
    // `oci_manifests::delete_in_tx` for the whole set: a record stays while
    // an edge still names it as a child (a live index references it).
    let removed = sqlx::query(
        "DELETE FROM oci_manifests om WHERE om.repository_id = $1 AND om.digest = ANY($2) \
         AND NOT EXISTS (SELECT 1 FROM oci_manifest_refs omr \
                         WHERE omr.repository_id = $1 AND omr.child_digest = om.digest)",
    )
    .bind(repo_id)
    .bind(&unheld)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let kept: Vec<String> = sqlx::query_scalar(
        "SELECT digest FROM oci_manifests WHERE repository_id = $1 AND digest = ANY($2)",
    )
    .bind(repo_id)
    .bind(&unheld)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((unheld.len(), removed, kept))
}

/// Whether repository `repo_id` itself records manifest `digest`: its
/// `oci_manifests` row, any tag of the repository naming it (a manifest a
/// pre-1.11 replica pushed before the row existed), or a live manifest-shaped
/// catalog row with those bytes (migrated data before the backfill records
/// it). Used for the children an index lists, which are read only when this
/// repository holds them.
pub(crate) async fn manifest_recorded_in_repository(
    db: &sqlx::PgPool,
    repo_id: Uuid,
    digest: &str,
) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        concat!(
            "SELECT EXISTS (SELECT 1 FROM oci_manifests WHERE repository_id = $1 AND digest = $2) \
                 OR EXISTS (SELECT 1 FROM oci_tags WHERE repository_id = $1 AND manifest_digest = $2) \
                 OR EXISTS (SELECT 1 FROM artifacts a WHERE a.repository_id = $1 \
                     AND $2 LIKE 'sha256:%' AND a.is_deleted = false \
                     AND a.checksum_sha256 = SUBSTRING($2 FROM 8)::bpchar AND ",
            crate::services::oci_migration_reindex::reindex_manifest_path_shape_sql!(),
            ")"
        ),
    )
    .bind(repo_id)
    .bind(digest)
    .fetch_one(db)
    .await?)
}

/// Whether repository `repo_id` records blob `digest` (its `oci_blobs` row),
/// the same record the registry's blob GET serves a hosted blob from. Used
/// for the config and provenance blobs an inspected manifest names: a
/// manifest can name any digest, and on storage shared by several
/// repositories the object of a blob recorded only for another repository is
/// readable by its digest key.
pub(crate) async fn blob_recorded_in_repository(
    db: &sqlx::PgPool,
    repo_id: Uuid,
    digest: &str,
) -> AppResult<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM oci_blobs WHERE repository_id = $1 AND digest = $2)",
    )
    .bind(repo_id)
    .bind(digest)
    .fetch_one(db)
    .await?)
}
