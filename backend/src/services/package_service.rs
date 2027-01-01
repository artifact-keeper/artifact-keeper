//! Package service.
//!
//! Auto-populates the `packages` and `package_versions` tables when artifacts
//! are uploaded. Uses UPSERT semantics so repeated publishes of the same
//! package collapse into one `packages` row with many `package_versions`.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::Value as JsonValue;
use sqlx::PgPool;
use tracing::warn;
use uuid::Uuid;

use crate::services::event_bus::EventBus;
use crate::services::version_semantics::CatalogVersion;

/// Deterministic `package_versions` upsert, shared by both arms of the
/// combined catalog statement in
/// [`PackageService::create_or_update_from_artifact`] (#2110).
///
/// Binds: `$1` = package_id, `$2` = version, `$3` = size_bytes,
/// `$4` = checksum_sha256. The `WHERE` guard keeps the representative row
/// deterministic across peers (lexicographically smallest
/// `(checksum, size)` wins) instead of "last writer wins". `RETURNING`
/// exposes the post-upsert `size_bytes` to the outer statement when the
/// insert or update actually happened; an unreferenced data-modifying CTE
/// still executes exactly once.
const VERSION_UPSERT_CTE: &str = r#"
                WITH upserted AS (
                    INSERT INTO package_versions (package_id, version, size_bytes, checksum_sha256)
                    VALUES ($1, $2, $3, $4)
                    ON CONFLICT (package_id, version) DO UPDATE SET
                        size_bytes      = EXCLUDED.size_bytes,
                        checksum_sha256 = EXCLUDED.checksum_sha256
                    WHERE (EXCLUDED.checksum_sha256, EXCLUDED.size_bytes)
                        < (package_versions.checksum_sha256, package_versions.size_bytes)
                    RETURNING size_bytes
                )
"#;

// ---------------------------------------------------------------------------
// Catalog liveness (#3660)
// ---------------------------------------------------------------------------
//
// `package_versions` carries no `artifact_id`: a version row is tied to its
// bytes only by `(packages.repository_id, package_versions.checksum_sha256)`,
// which is the checksum every writer of the catalog passes in (the artifact's
// own SHA-256, or for OCI the manifest digest that the manifest's `artifacts`
// row also records). That pair is therefore the join the read paths use to
// decide whether a catalog row still has bytes behind it.
//
// It names one file, and a version can have several (a PyPI wheel and sdist).
// The other files are found by the package's name and the version, where the
// `artifacts` rows carry the catalog's own coordinates (#7678). Maven, Gradle
// and SBT catalogue a name their rows do not carry, and an OCI manifest row
// is named `image:tag`, so for those the checksum stays the only link.
//
// Remote repositories are exempt. Proxy-cached artifacts are deliberately NOT
// written to the `artifacts` table (#1278 / #1280) while their catalog rows
// ARE written (#1999), so a liveness join would hide every proxy-cached
// package. For a remote repo "the artifact is gone" is a cache-expiry
// question, not a delete, and the catalog row is the only record there is.

/// Leaves out the sidecar rows that never register a version of their own (a
/// Go `.mod` / `.info`, a Helm `.prov`; see [`backfill_catalog_coordinates`]),
/// so one left behind does not keep its deleted package listed.
macro_rules! not_a_sidecar {
    ($alias:literal) => {
        concat!(
            "NOT (r.format = 'go' AND (",
            $alias,
            "path LIKE '%.mod' OR ",
            $alias,
            "path LIKE '%.info'))\n              AND NOT (r.format = 'helm' AND ",
            $alias,
            "path LIKE '%.prov')"
        )
    };
}

/// `EXISTS` test for a live `artifacts` row `a_live` linked to one
/// `package_versions` row by `$link`. Expects `p` (packages), `pv`
/// (package_versions) and `r` (repositories) in scope.
///
/// In an OCI repository a manifest row must be one of the package's own
/// image (`v2/<image>/manifests/<reference>`, #6845): every name holding the
/// same manifest has a row with its digest, so a digest match alone kept an
/// image listed after all its rows were deleted. `v2/-/<image>` is the shape
/// older imports wrote (`oci_migration_reindex::manifest_row_image`).
///
/// The quarantine arm is the same predicate the download path
/// (`quarantine_service::check_download_allowed`) and the catalog backfill
/// apply (#4196): a held (`quarantined` with an unexpired or permanent hold)
/// or `rejected` artifact is not live, so a package whose upload hold is
/// still on is not listed at publish time and a later rejection delists it;
/// a `released` (or elapsed-hold) artifact is live again, so release from
/// quarantine re-lists the package with no catalog write. Before this arm
/// existed the filter looked at `is_deleted` alone, which listed held
/// uploads immediately and never delisted them on rejection.
macro_rules! live_artifact_exists {
    ($($link:tt)+) => {
        concat!(
            r#"EXISTS (
            SELECT 1
            FROM artifacts a_live
            WHERE a_live.repository_id = p.repository_id
              AND "#,
            $($link)+,
            r#"
              AND a_live.is_deleted = false
              AND (
                    r.format NOT IN ('docker', 'podman', 'buildx', 'oras', 'wasm_oci', 'helm_oci')
                    OR a_live.path NOT LIKE 'v2/%/manifests/%'
                    OR a_live.path IN (
                        'v2/' || p.name || '/manifests/' || substring(a_live.path FROM '[^/]*$'),
                        'v2/-/' || p.name || '/manifests/' || substring(a_live.path FROM '[^/]*$')
                    )
              )
              AND (
                    a_live.quarantine_status IS NULL
                    OR a_live.quarantine_status IN ('released', 'clean', 'unscanned', 'flagged')
                    OR (
                      a_live.quarantine_status = 'quarantined'
                      AND a_live.quarantine_until IS NOT NULL
                      AND a_live.quarantine_until <= NOW()
                    )
              )
        )"#
        )
    };
}

/// Whether one `package_versions` row still has a live file: the one whose
/// checksum the row records, or any other artifact recorded under the
/// package's name and the version (#7678), as [`version_download_count_sql`]
/// counts them.
///
/// Two `EXISTS` rather than an `OR` inside one, so that each is a plain index
/// lookup per version: `idx_artifacts_checksum` for the first and, only when
/// that finds nothing, `idx_artifacts_repo_name_version`
/// `(repository_id, name, version)` for the second.
const LIVE_ARTIFACT_EXISTS: &str = concat!(
    "(",
    live_artifact_exists!("a_live.checksum_sha256 = pv.checksum_sha256"),
    " OR ",
    live_artifact_exists!(concat!(
        "a_live.name = p.name\n              AND a_live.version = pv.version\n              AND ",
        not_a_sidecar!("a_live.")
    )),
    ")"
);

/// SQL predicate that is true when a `packages` row still has at least one
/// version whose backing artifact is live (#3660).
///
/// Expects `p` (packages) and `r` (repositories) in scope. Soft-deleting the
/// last artifact of a package hides it from the catalog; restoring the
/// artifact (a re-upload flips `is_deleted` back to false) makes it reappear
/// with no catalog write, which is why the read paths filter rather than the
/// soft-delete path deleting rows.
pub fn live_package_predicate() -> String {
    format!(
        r#"(
    r.repo_type = 'remote'
    OR EXISTS (
        SELECT 1
        FROM package_versions pv
        WHERE pv.package_id = p.id
          AND {LIVE_ARTIFACT_EXISTS}
    )
)"#
    )
}

/// SQL predicate that is true when one `package_versions` row still has a live
/// backing artifact (#3660). Expects `pv`, `p` and `r` in scope.
pub fn live_package_version_predicate() -> String {
    format!(
        r#"(
    r.repo_type = 'remote'
    OR {LIVE_ARTIFACT_EXISTS}
)"#
    )
}

// ---------------------------------------------------------------------------
// Catalog download counts (#5346)
// ---------------------------------------------------------------------------
//
// The `packages.download_count` / `package_versions.download_count` columns
// (migration 019) were never written, so every package reported 0. The counts
// are computed at read time from the download history the serve paths already
// record instead: `download_statistics` (hosted, one row per served body,
// written off the hot path by the batched download-event dispatcher, #2522)
// and `proxy_download_statistics` (Remote pull-through serves, #2270/#4539).
// Nothing is added to the download path, and the counts cannot drift from the
// artifact download stats because they are the same rows.
//
// The stored columns stay (a 1.11 pod in a rolling upgrade still selects
// them) but are no longer read.

/// SQL expression for one `package_versions` row's download count (#5346).
/// Expects `pv`, `p` and `r` in scope.
///
/// Hosted serves: the `download_statistics` rows of the version's artifacts in
/// the package's repository, i.e. the artifact carrying the version's
/// representative checksum (the catalog's liveness join, #3660) plus every
/// artifact recorded under the package's name and the version (the other
/// files of a multi-file version, such as a Hugging Face model revision). It is
/// the sum of the download counts the artifact pages show for those files.
///
/// Remote serves: the `proxy_download_statistics` rows of the repository that
/// carry the version's digest (#4542), plus older rows with no digest of their
/// own served at the path of a cached object with it (the same two arms the
/// blast-radius report reads, keyed on `(repository_id, path)`, #6648).
///
/// In an OCI repository both count only the rows of the package's own image
/// (#7246), as the liveness test does (#6845): every name holding the same
/// manifest has rows with its digest, so a digest match alone gave each name
/// the pulls of all of them. A Docker Hub Remote records `library/<image>`.
///
/// `NULL` means "not tracked": a Remote version cataloged without a digest
/// (a streamed Maven pull-through, whose checksum is unknown when the row is
/// written) cannot be tied to any recorded serve, which is different from a
/// real 0. Every lookup is indexed: `idx_artifacts_checksum` /
/// `idx_artifacts_repo_name_version`, `idx_download_stats_artifact`,
/// `idx_proxy_dl_stats_checksum`, `idx_proxy_cache_repo_checksum` and
/// `idx_proxy_dl_stats_repo_path`.
pub fn version_download_count_sql() -> &'static str {
    r#"(CASE
    WHEN r.repo_type = 'remote' AND COALESCE(pv.checksum_sha256, '') = '' THEN NULL
    ELSE (
        SELECT COUNT(*)
        FROM download_statistics ds_pkg
        WHERE ds_pkg.artifact_id IN (
            SELECT a_dl.id
            FROM artifacts a_dl
            WHERE a_dl.repository_id = p.repository_id
              AND (
                    (pv.checksum_sha256 <> '' AND a_dl.checksum_sha256 = pv.checksum_sha256)
                    OR (a_dl.name = p.name AND a_dl.version = pv.version)
              )
              AND (
                    r.format NOT IN ('docker', 'podman', 'buildx', 'oras', 'wasm_oci', 'helm_oci')
                    OR a_dl.path NOT LIKE 'v2/%/manifests/%'
                    OR a_dl.path IN (
                        'v2/' || p.name || '/manifests/' || substring(a_dl.path FROM '[^/]*$'),
                        'v2/-/' || p.name || '/manifests/' || substring(a_dl.path FROM '[^/]*$')
                    )
              )
        )
    ) + (
        CASE WHEN r.repo_type = 'remote' THEN (
            SELECT COUNT(*)
            FROM proxy_download_statistics pd_pkg
            WHERE pd_pkg.repository_id = p.repository_id
              AND pd_pkg.checksum_sha256 = pv.checksum_sha256
              AND (
                    r.format NOT IN ('docker', 'podman', 'buildx', 'oras', 'wasm_oci', 'helm_oci')
                    OR pd_pkg.path NOT LIKE 'v2/%/manifests/%'
                    OR pd_pkg.path IN (
                        'v2/' || p.name || '/manifests/' || substring(pd_pkg.path FROM '[^/]*$'),
                        'v2/library/' || p.name || '/manifests/' || substring(pd_pkg.path FROM '[^/]*$')
                    )
              )
        ) + (
            SELECT COUNT(*)
            FROM proxy_download_statistics pd_pkg
            JOIN proxy_cache_artifacts pc_pkg
              ON pc_pkg.repository_id = pd_pkg.repository_id AND pc_pkg.path = pd_pkg.path
            WHERE pc_pkg.repository_id = p.repository_id
              AND pc_pkg.checksum_sha256 = pv.checksum_sha256
              AND pd_pkg.checksum_sha256 IS NULL
              AND (
                    r.format NOT IN ('docker', 'podman', 'buildx', 'oras', 'wasm_oci', 'helm_oci')
                    OR pd_pkg.path NOT LIKE 'v2/%/manifests/%'
                    OR pd_pkg.path IN (
                        'v2/' || p.name || '/manifests/' || substring(pd_pkg.path FROM '[^/]*$'),
                        'v2/library/' || p.name || '/manifests/' || substring(pd_pkg.path FROM '[^/]*$')
                    )
              )
        ) ELSE 0 END
    )
END)"#
}

/// Download counts of the packages in `package_ids` (#5346): the sum of their
/// live versions' counts ([`version_download_count_sql`]). One statement
/// for a whole listing page. A package missing from the map, or mapped to
/// `None`, is not tracked (a Remote package with no version digest).
///
/// In an OCI repository the tags of one image share its digest, and each tag
/// reports the pulls of that digest: a pull by digest names no tag, so there
/// is no count per tag. The package total therefore counts each digest once
/// (#7672) and can be lower than the sum over its version list.
pub async fn package_download_counts(
    db: &PgPool,
    package_ids: &[Uuid],
) -> sqlx::Result<std::collections::HashMap<Uuid, Option<i64>>> {
    if package_ids.is_empty() {
        return Ok(std::collections::HashMap::new());
    }
    let sql = format!(
        r#"
        WITH counted AS (
            SELECT DISTINCT ON (
                       pv.package_id,
                       CASE
                           WHEN r.format IN ('docker', 'podman', 'buildx', 'oras', 'wasm_oci', 'helm_oci')
                                AND pv.checksum_sha256 <> ''
                           THEN pv.checksum_sha256::text
                           ELSE pv.id::text
                       END
                   ) pv.id
            FROM packages p
            JOIN repositories r ON r.id = p.repository_id
            JOIN package_versions pv ON pv.package_id = p.id
            WHERE p.id = ANY($1)
              AND {live}
        )
        SELECT p.id, SUM({count})::BIGINT
        FROM counted
        JOIN package_versions pv ON pv.id = counted.id
        JOIN packages p ON p.id = pv.package_id
        JOIN repositories r ON r.id = p.repository_id
        GROUP BY p.id
        "#,
        count = version_download_count_sql(),
        live = live_package_version_predicate(),
    );
    let rows: Vec<(Uuid, Option<i64>)> = sqlx::query_as(sqlx::AssertSqlSafe(&*sql))
        .bind(package_ids)
        .fetch_all(db)
        .await?;
    Ok(rows.into_iter().collect())
}

/// [`package_download_counts`] of one package over only the live versions in
/// `versions` (#5253: the MCP versions a caller may list). `None` when none of
/// them is live, or none is tracked, as for a package with no counted version.
pub async fn package_download_count_over_versions(
    db: &PgPool,
    package_id: Uuid,
    versions: &[String],
) -> sqlx::Result<Option<i64>> {
    if versions.is_empty() {
        return Ok(None);
    }
    let sql = format!(
        r#"
        SELECT SUM({count})::BIGINT
        FROM packages p
        JOIN repositories r ON r.id = p.repository_id
        JOIN package_versions pv ON pv.package_id = p.id
        WHERE p.id = $1
          AND pv.version = ANY($2)
          AND {live}
        "#,
        count = version_download_count_sql(),
        live = live_package_version_predicate(),
    );
    sqlx::query_scalar(sqlx::AssertSqlSafe(&*sql))
        .bind(package_id)
        .bind(versions)
        .fetch_one(db)
        .await
}

/// Rows removed by [`prune_catalog_for_purged_artifact`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CatalogPrune {
    pub versions_removed: u64,
    pub packages_removed: u64,
}

/// SQL expression for the last push of one `package_versions` row's container
/// tag (#7676). Expects `pv`, `p` and `r` in scope.
///
/// `NULL` outside hosted container repositories, whose order does not use it:
/// in a Remote the tag row is written by a pull. `oci_tags.updated_at` moves on
/// every push of the tag, `package_versions.created_at` only on the first; it
/// stands in when the tag row is gone (a tag restored from the trash). One
/// lookup on the unique key `(repository_id, name, tag)` per version.
pub fn version_pushed_at_sql() -> &'static str {
    r#"(CASE
    WHEN r.repo_type <> 'remote'
         AND r.format IN ('docker', 'podman', 'buildx', 'oras', 'wasm_oci', 'helm_oci')
    THEN COALESCE(
        (
            SELECT t_push.updated_at
            FROM oci_tags t_push
            WHERE t_push.repository_id = p.repository_id
              AND t_push.name = p.name
              AND t_push.tag = pv.version
        ),
        pv.created_at
    )
END)"#
}

/// One version with a live artifact, as [`newest_catalog_version`] ranks it.
#[derive(Debug, Clone, sqlx::FromRow)]
pub struct LiveCatalogVersion {
    pub package_id: Uuid,
    pub version: String,
    pub size_bytes: i64,
    /// See [`version_pushed_at_sql`]. `None` where the order does not use it.
    pub pushed_at: Option<DateTime<Utc>>,
}

/// Every live version of the packages in `package_ids`.
pub async fn live_catalog_versions(
    db: &PgPool,
    package_ids: &[Uuid],
) -> sqlx::Result<Vec<LiveCatalogVersion>> {
    let live_version = live_package_version_predicate();
    let pushed_at = version_pushed_at_sql();
    sqlx::query_as(sqlx::AssertSqlSafe(&*format!(
        r#"
        SELECT pv.package_id, pv.version, pv.size_bytes, {pushed_at} AS pushed_at
        FROM package_versions pv
        JOIN packages p ON p.id = pv.package_id
        JOIN repositories r ON r.id = p.repository_id
        WHERE pv.package_id = ANY($1)
          AND {live_version}
        "#
    )))
    .bind(package_ids)
    .fetch_all(db)
    .await
}

/// The newest of `versions` of a `format` repository by the catalog's own
/// ordering ([`CatalogVersion`], the rule the publish upsert uses to move
/// `packages.version` forward). `None` when there is none.
pub fn newest_catalog_version<'a>(
    format: &str,
    versions: impl IntoIterator<Item = &'a LiveCatalogVersion>,
) -> Option<&'a LiveCatalogVersion> {
    versions
        .into_iter()
        .max_by_key(|v| CatalogVersion::new(format, &v.version).pushed_at(v.pushed_at))
}

/// What [`refresh_package_latest`] found and did.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct LatestRefresh {
    /// The repository's format (`repository_format` as text), `None` when the
    /// repository is gone. Returned so the delete hook can gate its npm-only
    /// step without a round trip of its own.
    pub format: Option<String>,
    /// Whether `packages.version` was moved.
    pub moved: bool,
}

/// Point the `(repository_id, name)` catalog row at its newest version that
/// still has a live artifact (#5632).
///
/// `packages.version` is the "Latest" the catalog and the UI install snippet
/// show, and the publish upsert only ever moves it forward. Both directions
/// of a soft delete call this: a delete (the version may be gone, so Latest
/// moves down to what is left) and a trash restore (the version is back, so
/// Latest moves up to it again). The ordering is [`CatalogVersion`], the
/// publish upsert's own rule; liveness is the read paths' predicate. A row
/// with no live version is left alone (the read paths hide it, and a restore
/// re-points it), as are Remote repositories (#3660). The write is
/// conditional on the version read, so a concurrent publish wins.
///
/// The row is found by `(repository_id, name)` (the `packages` unique key) and
/// its versions by `package_id`, both indexed. `name` is the CATALOG name:
/// callers holding an artifact row map it with [`catalog_package_name`] (or
/// call [`refresh_package_latest_for_artifact`]), since Maven's catalog name is
/// `groupId:artifactId`, not the artifact name (#5676).
pub async fn refresh_package_latest(
    db: &PgPool,
    repository_id: Uuid,
    name: &str,
) -> sqlx::Result<LatestRefresh> {
    let row: Option<(String, String, Option<Uuid>, Option<String>)> = sqlx::query_as(
        "SELECT r.format::text, r.repo_type::text, p.id, p.version \
         FROM repositories r \
         LEFT JOIN packages p ON p.repository_id = r.id AND p.name = $2 \
         WHERE r.id = $1",
    )
    .bind(repository_id)
    .bind(name)
    .fetch_optional(db)
    .await?;
    let Some((format, repo_type, package_id, current)) = row else {
        return Ok(LatestRefresh::default());
    };
    let mut out = LatestRefresh {
        format: Some(format.clone()),
        moved: false,
    };
    let (Some(package_id), Some(current)) = (package_id, current) else {
        return Ok(out);
    };
    if repo_type == "remote" {
        return Ok(out);
    }

    let live = live_catalog_versions(db, &[package_id]).await?;
    let Some(newest) = newest_catalog_version(&format, &live) else {
        return Ok(out);
    };
    if newest.version == current {
        return Ok(out);
    }
    out.moved = sqlx::query(
        "UPDATE packages SET version = $3, size_bytes = $4, updated_at = NOW() \
         WHERE id = $1 AND version = $2",
    )
    .bind(package_id)
    .bind(&current)
    .bind(&newest.version)
    .bind(newest.size_bytes)
    .execute(db)
    .await?
    .rows_affected()
        > 0;
    Ok(out)
}

/// The catalog package name the artifact row `(path, name)` of a `format`
/// repository registers under (#5676).
///
/// The artifact name for every format but the ones whose publish path
/// catalogues parsed coordinates the row does not carry: Maven/Gradle
/// (`groupId:artifactId`, #2723) and SBT (`org/module`). Same derivation as
/// the catalog backfill ([`backfill_catalog_coordinates`]); a path that does
/// not parse (a Maven sidecar) falls back to the artifact name, which finds
/// no catalog row.
pub fn catalog_package_name(format: &str, path: &str, name: &str) -> String {
    match format {
        "maven" | "gradle" | "sbt" => backfill_catalog_coordinates(format, path, name, Some("_"))
            .map(|(catalog, _)| catalog)
            .unwrap_or_else(|| name.to_string()),
        _ => name.to_string(),
    }
}

/// The format (`repository_format` as text) of repository `repository_id`,
/// `None` when it is gone.
pub async fn repository_format(db: &PgPool, repository_id: Uuid) -> sqlx::Result<Option<String>> {
    sqlx::query_scalar("SELECT format::text FROM repositories WHERE id = $1")
        .bind(repository_id)
        .fetch_optional(db)
        .await
}

/// [`refresh_package_latest`] for the catalog row the artifact `(path, name)`
/// registers under (#5676): what a trash restore calls, so a restored Maven
/// version moves its `groupId:artifactId` row's Latest back up.
pub async fn refresh_package_latest_for_artifact(
    db: &PgPool,
    repository_id: Uuid,
    name: &str,
    path: &str,
) -> sqlx::Result<LatestRefresh> {
    let Some(format) = repository_format(db, repository_id).await? else {
        return Ok(LatestRefresh::default());
    };
    let catalog = catalog_package_name(&format, path, name);
    refresh_package_latest(db, repository_id, &catalog).await
}

/// Drop the catalog rows left behind by a HARD-deleted artifact (#3660).
///
/// Only genuine purges may call this. Every format-native delete route
/// (`delete_chart`, npm unpublish, the NuGet/Conan/Debian/Incus deletes, the
/// lifecycle sweeps) and `ArtifactService::delete` are SOFT deletes: they flip
/// `is_deleted`, and a restore must bring the catalog row back. Removing the
/// row there would make a restore unrecoverable, so soft deletes are handled
/// by the read-path filter ([`live_package_predicate`]) instead and only the
/// hard deletes of soft-deleted `artifacts` rows — storage GC and a trash
/// purge — prune.
///
/// The version row is kept while ANY `artifacts` row (live or soft-deleted)
/// still carries the checksum, so purging one of several peers leaves the
/// catalog intact. When the version has another file, the row is pointed at
/// that one instead of removed (#7678), a live file before one in the trash,
/// so a purge of the last file still finds it by checksum. A `packages` row is
/// removed only once its last version has gone. Runs on the caller's
/// connection so it can join the purge's transaction.
pub async fn prune_catalog_for_purged_artifact(
    conn: &mut sqlx::PgConnection,
    repository_id: Uuid,
    checksum_sha256: &str,
) -> sqlx::Result<CatalogPrune> {
    // Catalog rows written without a usable digest (the streaming Maven proxy
    // path passes an empty string) have no link to prune through.
    if checksum_sha256.trim().len() != 64 {
        return Ok(CatalogPrune::default());
    }

    sqlx::query(concat!(
        r#"
        UPDATE package_versions pv
        SET checksum_sha256 = other.checksum_sha256,
            size_bytes = other.size_bytes
        FROM (
            SELECT DISTINCT ON (gone.id) gone.id, a.checksum_sha256, a.size_bytes
            FROM packages p
            JOIN repositories r ON r.id = p.repository_id
            JOIN package_versions gone ON gone.package_id = p.id
            JOIN artifacts a ON a.repository_id = p.repository_id
                            AND a.name = p.name
                            AND a.version = gone.version
            WHERE p.repository_id = $1
              AND gone.checksum_sha256 = $2
              AND "#,
        not_a_sidecar!("a."),
        r#"
              AND NOT EXISTS (
                  SELECT 1
                  FROM artifacts same
                  WHERE same.repository_id = p.repository_id
                    AND same.checksum_sha256 = gone.checksum_sha256
              )
            ORDER BY gone.id, a.is_deleted, a.checksum_sha256, a.size_bytes
        ) other
        WHERE pv.id = other.id
        "#
    ))
    .bind(repository_id)
    .bind(checksum_sha256.trim())
    .execute(&mut *conn)
    .await?;

    let package_ids: Vec<Uuid> = sqlx::query_scalar(
        r#"
        DELETE FROM package_versions pv
        USING packages p
        WHERE pv.package_id = p.id
          AND p.repository_id = $1
          AND pv.checksum_sha256 = $2
          AND NOT EXISTS (
              SELECT 1
              FROM artifacts a
              WHERE a.repository_id = p.repository_id
                AND a.checksum_sha256 = pv.checksum_sha256
          )
        RETURNING pv.package_id
        "#,
    )
    .bind(repository_id)
    .bind(checksum_sha256.trim())
    .fetch_all(&mut *conn)
    .await?;

    if package_ids.is_empty() {
        return Ok(CatalogPrune::default());
    }

    // Separate statement on purpose: a data-modifying CTE's outer subqueries
    // read the pre-statement snapshot, so an `EXISTS` folded into the delete
    // above would still see the version rows it just removed.
    let packages_removed = sqlx::query(
        r#"
        DELETE FROM packages p
        WHERE p.id = ANY($1)
          AND NOT EXISTS (
              SELECT 1 FROM package_versions pv WHERE pv.package_id = p.id
          )
        "#,
    )
    .bind(&package_ids)
    .execute(&mut *conn)
    .await?
    .rows_affected();

    Ok(CatalogPrune {
        versions_removed: package_ids.len() as u64,
        packages_removed,
    })
}

// ---------------------------------------------------------------------------
// Hosted publish registration (#3659)
// ---------------------------------------------------------------------------

/// The `artifacts` row a hosted publish has just written, as its handler
/// already holds it: the id its INSERT returned and the `uploaded_by` it bound.
///
/// This is everything the `artifact.uploaded` event needs, so the registration
/// below never reads the row back (#5573).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedArtifact {
    pub id: Uuid,
    pub uploaded_by: Option<Uuid>,
}

impl PublishedArtifact {
    /// The row `id` written with `uploaded_by = uploaded_by`.
    pub fn new(id: Uuid, uploaded_by: Uuid) -> Self {
        Self {
            id,
            uploaded_by: Some(uploaded_by),
        }
    }
}

/// Fire-and-forget catalog registration for a hosted publish (#3659), plus the
/// `artifact.uploaded` domain event that publish owes its subscribers (#3411).
///
/// The thin shape the native format handlers call right after their
/// `artifacts` INSERT: keyed on the format's own coordinates (never the
/// filename), tagged with the format in `metadata`, and unable to fail the
/// publish — [`PackageService::try_create_or_update_from_artifact`] swallows
/// and logs. `published` is the row that INSERT wrote.
#[allow(clippy::too_many_arguments)]
pub async fn register_published_package(
    db: &PgPool,
    event_bus: &Arc<EventBus>,
    published: PublishedArtifact,
    repository_id: Uuid,
    format: &str,
    name: &str,
    version: &str,
    size_bytes: i64,
    checksum_sha256: &str,
    description: Option<&str>,
) {
    register_published_package_with_metadata(
        db,
        event_bus,
        published,
        repository_id,
        name,
        version,
        size_bytes,
        checksum_sha256,
        description,
        Some(serde_json::json!({ "format": format })),
    )
    .await;
}

/// [`register_published_package`] for the handlers that carry richer catalog
/// `metadata` than a bare `{"format": ...}` (Conan's reference, Debian's
/// control fields, Maven's coordinates, PyPI's `requires_python`, ...).
///
/// This and its wrapper are the ONLY catalog entry points that emit
/// `artifact.uploaded`. Callers that register a catalog row for something that
/// is not a hosted publish — a proxy cache fill
/// (`ProxyService::index_cached_package`, `oci_v2::index_proxied_manifest_package`),
/// a migration import, or the generic upload API, whose event
/// `ArtifactService::finalize_upload` already emits — keep calling
/// [`PackageService::try_create_or_update_from_artifact`] directly and stay
/// silent. See #3411.
///
/// Before this existed the event had exactly one producer,
/// `ArtifactService::finalize_upload`, which only the generic upload API goes
/// through: a `cargo publish`, `npm publish` or `docker push` fired no webhook
/// and no email subscription at all. Hanging the emit off the shared catalog
/// registration gives every hosted format handler the producer it lacked,
/// without ~20 per-handler emit sites to keep in step.
///
/// The event carries `published` exactly as `finalize_upload`'s does: the
/// artifact id as the entity and its uploader as the actor. It used to resolve
/// the row by `(repository_id, checksum_sha256)` instead, a query no index
/// serves that became the largest database cost of a busy hosted Maven
/// repository's publishing, and that named the wrong row when another live
/// file in the repository had the same content (#5573).
///
/// Only `artifact.uploaded`, never `artifact.created`: both names collapse
/// onto the single `artifact_uploaded` subscription in
/// `webhook_producer::map_event_type` and `email_dispatcher`, so emitting both
/// would double-deliver. `.created` stays an accepted alias on the consuming
/// side only.
#[allow(clippy::too_many_arguments)]
pub async fn register_published_package_with_metadata(
    db: &PgPool,
    event_bus: &Arc<EventBus>,
    published: PublishedArtifact,
    repository_id: Uuid,
    name: &str,
    version: &str,
    size_bytes: i64,
    checksum_sha256: &str,
    description: Option<&str>,
    metadata: Option<JsonValue>,
) {
    PackageService::new(db.clone())
        .try_create_or_update_from_artifact(
            repository_id,
            name,
            version,
            size_bytes,
            checksum_sha256,
            description,
            metadata,
        )
        .await;

    event_bus.emit_for_repo(
        "artifact.uploaded",
        published.id,
        repository_id,
        published.uploaded_by.map(|id| id.to_string()),
    );
}

/// Service for managing package and package_version records.
pub struct PackageService {
    db: PgPool,
}

impl PackageService {
    /// Create a new package service.
    pub fn new(db: PgPool) -> Self {
        Self { db }
    }

    /// Create or update a package and its version record from an uploaded
    /// artifact.
    ///
    /// This is a best-effort operation: callers should log failures rather
    /// than propagate them so that the artifact upload itself is never
    /// blocked.
    ///
    /// Returns the `packages.id` on success.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_or_update_from_artifact(
        &self,
        repository_id: Uuid,
        name: &str,
        version: &str,
        size_bytes: i64,
        checksum_sha256: &str,
        description: Option<&str>,
        metadata: Option<JsonValue>,
    ) -> anyhow::Result<Uuid> {
        // The boxed Acquire future keeps the catalog writers' nested handler futures bounded.
        let mut conn = sqlx::Acquire::acquire(&self.db).await?;
        Self::create_or_update_on(
            &mut conn,
            repository_id,
            name,
            version,
            size_bytes,
            checksum_sha256,
            description,
            metadata,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_or_update_on(
        conn: &mut sqlx::PgConnection,
        repository_id: Uuid,
        name: &str,
        version: &str,
        size_bytes: i64,
        checksum_sha256: &str,
        description: Option<&str>,
        metadata: Option<JsonValue>,
    ) -> anyhow::Result<Uuid> {
        // Keep one package row per repository/name and let that row reflect
        // the latest known version. The row's size is synchronized after the
        // deterministic `package_versions` upsert below so multi-asset package
        // formats do not depend on upload or replication order.
        //
        // On conflict the update is a deliberate no-op whose only purpose is
        // to make `RETURNING` yield the existing row (`ON CONFLICT DO
        // NOTHING` returns nothing), collapsing the previous
        // insert-then-select round trips into one (#2110). The returned
        // `version` is the pre-existing one on conflict and the incoming one
        // on a fresh insert, so the gate below reduces to the old behavior in
        // both cases (a fresh insert is the same version and updates,
        // matching the old `inserted => true` arm). `updated_at` is bumped by
        // the follow-up statement on every path, exactly as before. The
        // format and type come back with the row, two primary-key reads in
        // the same statement: remote pulls take this path too.
        let row: (Uuid, String, String, String) = sqlx::query_as(
            r#"
            INSERT INTO packages (repository_id, name, version, description, size_bytes, metadata)
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (repository_id, name) DO UPDATE
                SET updated_at = packages.updated_at
            RETURNING id, version,
                      (SELECT r.format::text FROM repositories r WHERE r.id = $1),
                      (SELECT r.repo_type::text FROM repositories r WHERE r.id = $1)
            "#,
        )
        .bind(repository_id)
        .bind(name)
        .bind(version)
        .bind(description)
        .bind(size_bytes)
        .bind(&metadata)
        .fetch_one(&mut *conn)
        .await?;

        let (package_id, current_version, format, repo_type) = row;

        // A prerelease does not replace a release (#7660). Of two container
        // tags that are no versions, this one is the newest push, except in a
        // Remote, where it was only pulled (#7676).
        let pushed_now = (repo_type != "remote").then(Utc::now);
        let should_update_package_row = version == current_version
            || CatalogVersion::new(&format, version).pushed_at(pushed_now)
                >= CatalogVersion::new(&format, &current_version);

        // Keep `package_versions` deterministic when a package format
        // publishes multiple physical assets for the same version. Different
        // peers may process Maven JAR/POM/module/classifier files or PyPI
        // wheel/sdist artifacts in different
        // orders during replication recovery, so "last writer wins" makes
        // otherwise-equivalent repositories diverge at the DB row level.
        //
        // The `packages`-row synchronization is folded into the same
        // statement via a data-modifying CTE (#2110) — one round trip
        // instead of two. CTE visibility rules matter here: the outer
        // UPDATE's subqueries see the snapshot from BEFORE the statement, so
        // the representative `size_bytes` must come from the CTE's
        // `RETURNING` (fresh insert / winning update) and only fall back to
        // the pre-existing `package_versions` row when the deterministic
        // guard rejected the update (in which case that row is unchanged and
        // still the representative).
        if should_update_package_row {
            // #3931: two concurrent publishes of the same (package, version)
            // race this statement — the loser's ON CONFLICT guard returns no
            // `upserted` row and the fallback subquery still reads the
            // statement-start snapshot, which predates the winner's
            // just-committed `package_versions` row, so `COALESCE(NULL, NULL)`
            // lands in `packages.size_bytes NOT NULL` (23502). A retry gets a
            // fresh snapshot where the winner's row is visible. Bounded; any
            // other error propagates immediately.
            let mut attempt = 0;
            loop {
                attempt += 1;
                let result = sqlx::query(sqlx::AssertSqlSafe(&*format!(
                    r#"
                {VERSION_UPSERT_CTE}
                UPDATE packages
                SET version = $2,
                    description = COALESCE($5, description),
                    size_bytes = COALESCE(
                        (SELECT upserted.size_bytes FROM upserted),
                        (
                            SELECT pv.size_bytes
                            FROM package_versions pv
                            WHERE pv.package_id = packages.id
                              AND pv.version = $2
                        )
                    ),
                    metadata = COALESCE($6, metadata),
                    updated_at = NOW()
                WHERE id = $1
                "#
                )))
                .bind(package_id)
                .bind(version)
                .bind(size_bytes)
                .bind(checksum_sha256)
                .bind(description)
                .bind(&metadata)
                .execute(&mut *conn)
                .await;
                const MAX_UPSERT_ATTEMPTS: u32 = 3;
                let retryable = matches!(&result, Err(e)
                    if e.as_database_error().and_then(|d| d.code()).as_deref() == Some("23502"));
                if !retryable || attempt >= MAX_UPSERT_ATTEMPTS {
                    result?;
                    break;
                }
            }
        } else {
            // Data-modifying CTEs execute exactly once even when
            // unreferenced, so the version upsert still runs.
            sqlx::query(sqlx::AssertSqlSafe(&*format!(
                r#"
                {VERSION_UPSERT_CTE}
                UPDATE packages
                SET updated_at = NOW()
                WHERE id = $1
                "#
            )))
            .bind(package_id)
            .bind(version)
            .bind(size_bytes)
            .bind(checksum_sha256)
            .execute(&mut *conn)
            .await?;
        }

        Ok(package_id)
    }

    /// Repair both records or neither. The row version also fences a delete,
    /// quarantine or replacement after the page of candidates was read.
    async fn repair_generic_chunked(&self, row: &BackfillRow) -> anyhow::Result<bool> {
        let Some((name, version)) = crate::formats::generic::path_coordinates(&row.path) else {
            return Ok(false);
        };
        let mut tx = self.db.begin().await?;
        let updated = sqlx::query(
            "UPDATE artifacts SET name = $2, version = $3 WHERE id = $1 AND xmin::text = $4",
        )
        .bind(row.id)
        .bind(name)
        .bind(version)
        .bind(&row.row_version)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() == 0 {
            return Ok(false);
        }
        Self::create_or_update_on(
            &mut tx,
            row.repository_id,
            name,
            version,
            row.size_bytes,
            row.checksum_sha256.trim(),
            None,
            None,
        )
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// Walk the live `artifacts` rows of every catalog-eligible hosted
    /// repository and upsert their catalog rows (#3659 backfill).
    ///
    /// The native format handlers only started writing `packages` /
    /// `package_versions` when their registration landed, so everything
    /// published before that stays off the Packages page until it is
    /// re-published. This replays those publishes through the same upsert the
    /// handlers call, which makes it idempotent: re-running it produces the
    /// same rows.
    ///
    /// Scope is deliberately the formats whose `artifacts` rows carry the
    /// catalog coordinates directly (see [`backfill_catalog_coordinates`]).
    /// Maven/OCI/npm/PyPI/NuGet/Composer/Conan/Debian/Incus derive their
    /// catalog name from parsed coordinates the `artifacts` row does not
    /// record, and have registered on publish for much longer; they are left
    /// to their own publish path.
    ///
    /// Naming a hosted generic repository also repairs legacy chunked uploads
    /// whose completed sessions confirm that neither coordinate was supplied.
    /// The unscoped walk does not change generic repositories.
    pub async fn backfill_catalog(
        &self,
        repository_id: Option<Uuid>,
    ) -> anyhow::Result<CatalogBackfillReport> {
        const PAGE: i64 = 500;

        let mut report = CatalogBackfillReport::default();
        let mut cursor = Uuid::nil();

        loop {
            // A quarantined or rejected artifact is withheld from every
            // download and listing path (the `NOT IN` idiom below is the one
            // those paths use, including the expiry escape hatch a timed
            // quarantine gets). Cataloguing one would advertise a package the
            // registry refuses to serve, and nothing removes the row when the
            // verdict does not change.
            let rows: Vec<BackfillRow> = sqlx::query_as(
                r#"
                SELECT a.id, a.repository_id, r.format::text AS format, a.path, a.name,
                       a.version, a.size_bytes, a.checksum_sha256, a.xmin::text AS row_version
                FROM artifacts a
                JOIN repositories r ON r.id = a.repository_id
                WHERE a.is_deleted = false
                  AND r.repo_type <> 'remote'
                  AND (r.format::text = ANY($1) OR (
                    r.id = $4 AND r.format = 'generic' AND r.repo_type IN ('local', 'staging')
                    AND COALESCE(lower(trim(r.format_key)), '') IN ('', 'generic')
                    AND a.version IS NULL AND a.name = split_part(a.path, '/', -1)
                    AND a.name <> '' AND a.path LIKE '%/%/%'
                    -- Match sessions as a set, not a scan of all completed sessions per candidate.
                    AND a.id IN (
                      SELECT old.id FROM upload_sessions s
                      JOIN artifacts old ON old.repository_id = s.repository_id AND old.path = s.artifact_path
                      WHERE s.repository_id = $4 AND s.status = 'completed'
                        AND s.user_id = old.uploaded_by AND s.checksum_sha256 = old.checksum_sha256
                        AND s.total_size = old.size_bytes AND old.updated_at BETWEEN s.created_at AND s.updated_at
                        AND NOT s.is_replication AND s.artifact_name IS NULL AND s.artifact_version IS NULL
                    )
                  ))
                  AND ($4::uuid IS NULL OR a.repository_id = $4)
                  AND (
                    a.quarantine_status IS NULL
                    OR a.quarantine_status IN ('released', 'clean', 'unscanned', 'flagged')
                    OR (
                      a.quarantine_status = 'quarantined'
                      AND a.quarantine_until IS NOT NULL
                      AND a.quarantine_until <= NOW()
                    )
                  )
                  AND a.id > $2
                ORDER BY a.id
                LIMIT $3
                "#,
            )
            .bind(BACKFILL_FORMATS)
            .bind(cursor)
            .bind(PAGE)
            .bind(repository_id)
            .fetch_all(&self.db)
            .await?;

            if rows.is_empty() {
                break;
            }

            for row in &rows {
                report.artifacts_scanned += 1;
                if row.format == "generic" {
                    match self.repair_generic_chunked(row).await {
                        Ok(true) => report.packages_registered += 1,
                        Ok(false) => report.artifacts_skipped += 1,
                        Err(e) => {
                            report.artifacts_failed += 1;
                            warn!("Generic catalog repair failed for {}: {e}", row.path);
                        }
                    }
                    continue;
                }
                let Some((name, version)) = backfill_catalog_coordinates(
                    &row.format,
                    &row.path,
                    &row.name,
                    row.version.as_deref(),
                ) else {
                    report.artifacts_skipped += 1;
                    continue;
                };

                // `description`/`metadata` stay `None`: the upsert COALESCEs
                // them, so a backfill never overwrites the richer values a
                // real publish already recorded, and the `format` shown on the
                // Packages page comes from the repository row anyway.
                match self
                    .create_or_update_from_artifact(
                        row.repository_id,
                        &name,
                        &version,
                        row.size_bytes,
                        row.checksum_sha256.trim(),
                        None,
                        None,
                    )
                    .await
                {
                    Ok(_) => {
                        report.packages_registered += 1;
                        // #4633: the upsert just reset the version to this
                        // one file's size; a Maven version is its files' sum,
                        // as the publish path records it.
                        if matches!(row.format.as_str(), "maven" | "gradle") {
                            if let Some(directory) =
                                crate::api::handlers::maven::maven_version_directory(&row.path)
                            {
                                self.try_set_version_size_to_directory_total(
                                    row.repository_id,
                                    &name,
                                    &version,
                                    directory,
                                )
                                .await;
                            }
                        }
                    }
                    Err(e) => {
                        report.artifacts_failed += 1;
                        warn!("Catalog backfill failed for {name}@{version}: {e}");
                    }
                }
            }

            cursor = rows[rows.len() - 1].id;
            if (rows.len() as i64) < PAGE {
                break;
            }
        }

        Ok(report)
    }

    /// Raise the recorded size of an existing catalog version whose size is a
    /// DERIVED AGGREGATE rather than a property of one uploaded asset (#3601).
    ///
    /// [`Self::create_or_update_from_artifact`]'s `package_versions` guard
    /// keeps the lexicographically SMALLEST `(checksum, size_bytes)` so that
    /// multi-asset formats (Maven's jar/pom/classifiers, PyPI's wheel+sdist)
    /// converge on the same representative row whatever order peers process
    /// the assets in. That is the right rule when the competing sizes are
    /// alternative measurements of the same version.
    ///
    /// An OCI image index is a different shape: its size is the SUM over
    /// child manifests that a proxy fetches one at a time, so the sizes it
    /// reports are successive partial sums of one growing set, and the
    /// complete one is the largest. Under the smallest-wins guard the first
    /// (empty) sum would win forever and a proxied multi-arch tag would stay
    /// at 0. Largest-wins is just as order-independent for this shape: every
    /// fetch order converges on the same final number.
    ///
    /// Deliberately bump-only -- it never CREATES a row. A caller that has
    /// only a child manifest in hand must not be able to publish a package
    /// the catalog gate has not already agreed to advertise (#3611); it may
    /// only correct one that is already listed. `checksum_sha256` must match
    /// too, so a tag that has since moved to another manifest is not resized
    /// from the old one's children.
    ///
    /// Best-effort: logs and swallows, like every other catalog write.
    pub async fn try_bump_version_size(
        &self,
        repository_id: Uuid,
        name: &str,
        version: &str,
        checksum_sha256: &str,
        size_bytes: i64,
    ) {
        // The `packages` row carries the representative size for the version
        // it currently points at, so it is synchronized in the same statement
        // -- and only when it still points at THIS version.
        let result = sqlx::query(
            r#"
            WITH bumped AS (
                UPDATE package_versions pv
                   SET size_bytes = $5
                  FROM packages p
                 WHERE p.id = pv.package_id
                   AND p.repository_id = $1
                   AND p.name = $2
                   AND pv.version = $3
                   AND pv.checksum_sha256 = $4
                   AND pv.size_bytes < $5
                RETURNING pv.package_id, pv.version, pv.size_bytes
            )
            UPDATE packages
               SET size_bytes = bumped.size_bytes,
                   updated_at = NOW()
              FROM bumped
             WHERE packages.id = bumped.package_id
               AND packages.version = bumped.version
            "#,
        )
        .bind(repository_id)
        .bind(name)
        .bind(version)
        .bind(checksum_sha256)
        .bind(size_bytes)
        .execute(&self.db)
        .await;

        if let Err(e) = result {
            warn!("Failed to bump package size for {name}@{version} in repo {repository_id}: {e}");
        }
    }

    /// Set the recorded size of a catalog version to the TOTAL of the live
    /// artifact files stored directly under `directory` (#4633).
    ///
    /// A Maven version (GAV) is one directory holding several distinct files
    /// (jar, pom, sources, javadoc, classifiers, `.module`), each registered
    /// through [`Self::create_or_update_from_artifact`] with its own size. The
    /// smallest-`(checksum, size)` guard there keeps ONE of those files as the
    /// representative row, so the Packages page showed one file's size (often
    /// the pom's few KB) for a version whose jar was megabytes. The files are
    /// parts of the version, not alternative measurements of it, so the
    /// version's size is their sum; a sum is order-independent too, so peers
    /// that process the files in different orders still converge (#2110).
    ///
    /// `directory` is the version directory with its trailing `/`. Only files
    /// directly inside it count (a deeper path is another coordinate), and
    /// only rows that are not soft-deleted. Checksum sidecars and
    /// `maven-metadata.xml` are row-less puts, so they never appear here.
    ///
    /// Call it right after each registration of a file of the version: the
    /// registration may have reset the size to that one file, and this
    /// recomputes it from the `artifacts` rows. The version row is locked
    /// first and the total is read in a later statement, so two concurrent
    /// uploads of files of one version serialize here and the second sees the
    /// first's committed row; the last writer always records the full total.
    /// The `packages` row is synchronized only while it still points at this
    /// version, as [`Self::try_bump_version_size`] does.
    ///
    /// Like every catalog write it never creates a row and never fails the
    /// publish: errors are logged and swallowed.
    pub async fn try_set_version_size_to_directory_total(
        &self,
        repository_id: Uuid,
        name: &str,
        version: &str,
        directory: &str,
    ) {
        if let Err(e) = self
            .set_version_size_to_directory_total(repository_id, name, version, directory)
            .await
        {
            warn!(
                "Failed to set package size for {name}@{version} in repo {repository_id} to \
                 its files' total: {e}"
            );
        }
    }

    async fn set_version_size_to_directory_total(
        &self,
        repository_id: Uuid,
        name: &str,
        version: &str,
        directory: &str,
    ) -> Result<(), sqlx::Error> {
        let mut tx = self.db.begin().await?;
        let version_row: Option<Uuid> = sqlx::query_scalar(
            r#"
            SELECT pv.id
              FROM package_versions pv
              JOIN packages p ON p.id = pv.package_id
             WHERE p.repository_id = $1
               AND p.name = $2
               AND pv.version = $3
               FOR UPDATE OF pv
            "#,
        )
        .bind(repository_id)
        .bind(name)
        .bind(version)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(version_row) = version_row else {
            return tx.commit().await;
        };

        // `idx_artifacts_repo_path_pattern` (migration 110) serves the
        // left-anchored LIKE; the `strpos` arm keeps only direct children.
        let pattern = format!("{}%", crate::api::handlers::escape_like_literal(directory));
        sqlx::query(
            r#"
            WITH total AS (
                SELECT COALESCE(SUM(a.size_bytes), 0)::BIGINT AS size_bytes
                  FROM artifacts a
                 WHERE a.repository_id = $1
                   AND a.path LIKE $2 ESCAPE '\'
                   AND strpos(substr(a.path, $3 + 1), '/') = 0
                   AND a.is_deleted = false
            ),
            updated AS (
                UPDATE package_versions pv
                   SET size_bytes = total.size_bytes
                  FROM total
                 WHERE pv.id = $4
                RETURNING pv.package_id, pv.version, pv.size_bytes
            )
            UPDATE packages
               SET size_bytes = updated.size_bytes
              FROM updated
             WHERE packages.id = updated.package_id
               AND packages.version = updated.version
            "#,
        )
        .bind(repository_id)
        .bind(&pattern)
        .bind(directory.chars().count() as i32)
        .bind(version_row)
        .execute(&mut *tx)
        .await?;
        tx.commit().await
    }

    /// Fire-and-forget wrapper that logs errors instead of propagating them.
    #[allow(clippy::too_many_arguments)]
    pub async fn try_create_or_update_from_artifact(
        &self,
        repository_id: Uuid,
        name: &str,
        version: &str,
        size_bytes: i64,
        checksum_sha256: &str,
        description: Option<&str>,
        metadata: Option<JsonValue>,
    ) {
        if let Err(e) = self
            .create_or_update_from_artifact(
                repository_id,
                name,
                version,
                size_bytes,
                checksum_sha256,
                description,
                metadata,
            )
            .await
        {
            warn!(
                "Failed to populate package record for {name}@{version} in repo {repository_id}: {e}"
            );
        }
    }
}

/// Repository formats the catalog backfill walks (#3659).
///
/// Each of these writes `artifacts.name` / `artifacts.version` with the
/// format's own package coordinates at publish time (or, for `sbt`, `maven`
/// and `gradle`, encodes them in the path), so the catalog row can be
/// reconstructed from the artifact row alone.
///
/// `docker`/`oci` is deliberately absent: a tag's identity lives in the
/// manifest, not in the `artifacts` row, and migrated manifests have their own
/// reindex (`oci_migration_reindex`). Generic is handled only on a scoped
/// repair (#6919). `npm`, `pypi` and `nuget` are
/// absent too — their handlers already register on publish, and `nuget` in
/// particular resolves display casing against the existing row (#3978), which
/// a row-only walk cannot reproduce.
pub const BACKFILL_FORMATS: &[&str] = &[
    "agentplugins",
    "alpine",
    "cargo",
    "chef",
    "cocoapods",
    "conda",
    "conda_native",
    "go",
    "gradle",
    "helm",
    "huggingface",
    "jetbrains",
    "maven",
    "opentofu",
    "protobuf",
    "pub",
    "rpm",
    "sbt",
    "swift",
    "terraform",
    "vscode",
];

/// Counts reported by [`PackageService::backfill_catalog`].
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct CatalogBackfillReport {
    /// Live artifact rows considered.
    pub artifacts_scanned: i64,
    /// Catalog upserts performed (one per considered artifact; repeated
    /// coordinates collapse into the same rows).
    pub packages_registered: i64,
    /// Rows with no derivable package coordinates (index/sidecar rows, rows
    /// with no version).
    pub artifacts_skipped: i64,
    /// Rows whose upsert errored. Non-fatal: the walk continues.
    pub artifacts_failed: i64,
}

#[derive(sqlx::FromRow)]
struct BackfillRow {
    id: Uuid,
    row_version: String,
    repository_id: Uuid,
    format: String,
    path: String,
    name: String,
    version: Option<String>,
    size_bytes: i64,
    checksum_sha256: String,
}

/// True for a Maven path that describes a package rather than being one:
/// repository metadata, or a checksum/signature beside a real asset (#4169).
pub(crate) fn is_maven_sidecar(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    file == "maven-metadata.xml"
        || file == "maven-metadata-local.xml"
        || [".md5", ".sha1", ".sha256", ".sha512", ".asc"]
            .iter()
            .any(|ext| file.ends_with(ext))
}

/// The catalog `(groupId:artifactId, version, version directory)` of a Maven
/// or Gradle path, or `None` when the path is not a package file: a sidecar,
/// a resolver file such as `_remote.repositories`, or a path too short for
/// `groupId/artifactId/version/file`. Publish time and the backfill both use
/// it, so neither can register a group directory as a package (#6271)
pub(crate) fn maven_catalog_coordinates(path: &str) -> Option<(String, String, Option<&str>)> {
    if is_maven_sidecar(path) {
        return None;
    }
    let coords = crate::formats::maven::MavenHandler::parse_coordinates(path).ok()?;
    let group_id = coords.group_id.trim();
    let artifact_id = coords.artifact_id.trim();
    let version = coords.version.trim();
    if group_id.is_empty() || artifact_id.is_empty() || version.is_empty() {
        return None;
    }
    Some((
        format!("{group_id}:{artifact_id}"),
        version.to_string(),
        crate::api::handlers::maven::maven_version_directory(path),
    ))
}

/// Derive the catalog `(name, version)` for one artifact row during the
/// backfill (#3659).
///
/// Pure so the per-format rules are unit-testable without a database. Returns
/// `None` for rows that are not packages (no version, index/label fixtures).
pub fn backfill_catalog_coordinates(
    format: &str,
    path: &str,
    name: &str,
    version: Option<&str>,
) -> Option<(String, String)> {
    let version = version.map(str::trim).filter(|v| !v.is_empty())?;

    match format {
        // Maven writes the bare `artifactId` to `artifacts.name` and keeps the
        // `groupId` only in the path, while the handler catalogues the full
        // `groupId:artifactId` (#2723). Taking `artifacts.name` here would put
        // a second, group-less row beside the handler's for every module, so
        // the coordinate is parsed back out of the path the same way both
        // Maven writers derive it. The path also carries the directory
        // version (#3064), which is the one the handler registers.
        "maven" | "gradle" => {
            // `parse_coordinates` ACCEPTS a repository-metadata filename and
            // reads the coordinates off whatever directory it happens to sit
            // in, so `com/acme/widget/maven-metadata.xml` comes back as
            // `com:acme` at version `widget`. Those files are not packages;
            // reject them before parsing rather than registering a directory
            // as one. A checksum or signature beside a real asset is dropped
            // for the same reason — it is not a distributable in its own
            // right, and the asset it describes registers the version anyway.
            maven_catalog_coordinates(path).map(|(name, version, _)| (name, version))
        }
        // SBT/Ivy stores the filename stem (which embeds the revision) in
        // `artifacts.name`; the package coordinate is the Ivy `org/module`,
        // which only the path carries.
        "sbt" => {
            let info = crate::formats::sbt::SbtHandler::parse_path(path).ok()?;
            let revision = info.revision?;
            let revision = revision.trim();
            if revision.is_empty() || info.org.is_empty() || info.module.is_empty() {
                return None;
            }
            Some((
                format!("{}/{}", info.org, info.module),
                revision.to_string(),
            ))
        }
        // The protobuf label index is an artifact row, not a module.
        "protobuf" if version == "_labels" => None,
        // Go publishes two artifact rows per module version: the `.zip` (the
        // distributable) and the `.mod`/`.info` sidecars. Helm charts carry a
        // `.prov` provenance sidecar. None of those may register catalog rows:
        // the archive row does, and letting the sidecar race it makes the
        // catalog's size_bytes flip with row order (#4191).
        "go" if path.ends_with(".mod") || path.ends_with(".info") => None,
        "helm" if path.ends_with(".prov") => None,
        _ => {
            let name = name.trim();
            if name.is_empty() {
                return None;
            }
            Some((name.to_string(), version.to_string()))
        }
    }
}

#[cfg(test)]
fn should_replace_package_version(
    existing_checksum_sha256: &str,
    existing_size_bytes: i64,
    candidate_checksum_sha256: &str,
    candidate_size_bytes: i64,
) -> bool {
    (candidate_checksum_sha256, candidate_size_bytes)
        < (existing_checksum_sha256, existing_size_bytes)
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    /// #6819: the listing predicates of the four `query!` macro sites
    /// (cocoapods x1, terraform x3) and the two runtime queries in this file
    /// list the downloadable statuses rather than
    /// exclude the held ones, as `check_download_allowed` does. The needles
    /// are built at run time so this test does not count itself.
    #[test]
    fn listing_predicates_use_the_download_gate_allow_list() {
        let allow = format!(
            "quarantine_status IN ({})",
            "'released', 'clean', 'unscanned', 'flagged'"
        );
        let excluded = [
            format!("NOT IN ('quarantined',{}'rejected')", ""),
            format!("NOT IN ('quarantined', {})", "'rejected')"),
            format!("NOT IN ('rejected', {})", "'quarantined')"),
            format!("NOT IN ('rejected',{}'quarantined')", ""),
        ];
        for (file, src, expected) in [
            (
                "cocoapods.rs",
                include_str!("../api/handlers/cocoapods.rs"),
                1,
            ),
            (
                "terraform.rs",
                include_str!("../api/handlers/terraform.rs"),
                3,
            ),
            ("package_service.rs", include_str!("package_service.rs"), 2),
        ] {
            assert_eq!(src.matches(allow.as_str()).count(), expected, "{file}");
            for needle in &excluded {
                assert!(!src.contains(needle.as_str()), "{file} still has {needle}");
            }
        }
    }

    /// #3411: a proxy cache fill is not an upload.
    ///
    /// `ProxyService::index_cached_package` and
    /// `oci_v2::index_proxied_manifest_package` register catalog rows for bytes
    /// fetched from an upstream on a client's behalf, not published by one — and
    /// for a Remote repository there is no `artifacts` row at all (#1278/#1280).
    /// They must keep calling the neutral
    /// [`PackageService::try_create_or_update_from_artifact`]; routing them
    /// through [`register_published_package`] or
    /// [`register_published_package_with_metadata`] would fire an
    /// `artifact.uploaded` webhook on every cache miss.
    #[test]
    fn proxy_cache_fill_does_not_use_the_hosted_publish_entry_point() {
        let src = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
        let proxy = std::fs::read_to_string(src.join("services/proxy_service.rs"))
            .expect("proxy_service.rs readable");
        let oci = std::fs::read_to_string(src.join("api/handlers/oci_v2.rs"))
            .expect("oci_v2.rs readable");
        // oci_v2 has BOTH a hosted push and a proxy indexer, so scope the scan
        // to the proxy one's body.
        let at = oci
            .find("async fn index_proxied_manifest_package(")
            .expect("proxy manifest indexer still exists");
        let body = &oci[at..at + oci[at..].find("\n}\n").expect("function end")];

        for (what, text) in [
            ("proxy_service", proxy.as_str()),
            ("oci proxy indexer", body),
        ] {
            assert!(
                !text.contains("register_published_package"),
                "{what} registers catalog rows for a CACHE FILL; it must not call the \
                 hosted publish entry point, which emits artifact.uploaded (#3411)"
            );
        }
    }

    /// #5573: the hosted publish registration emits `artifact.uploaded` from
    /// the row its caller passes and never reads `artifacts` back. The read
    /// it used to do, `(repository_id, checksum_sha256)` ordered by
    /// `created_at`, has no fitting index and was the largest database cost
    /// of a busy Maven repository's publishing.
    #[test]
    fn hosted_publish_registration_does_not_query_artifacts() {
        let src = include_str!("package_service.rs");
        let start = src
            .find("pub async fn register_published_package(")
            .expect("registration entry point exists");
        let end = src
            .find("/// Service for managing package and package_version records.")
            .expect("PackageService follows the registration");
        let registration = &src[start..end];
        for needle in ["FROM artifacts", "sqlx::query"] {
            assert!(
                !registration.contains(needle),
                "the publish registration must not query the database for the event \
                 (found `{needle}`); the caller passes the row it wrote (#5573)"
            );
        }
        assert!(
            registration.contains("\"artifact.uploaded\"") && registration.contains("published.id"),
            "the registration emits artifact.uploaded for the row it was handed"
        );
    }

    // -----------------------------------------------------------------------
    // PackageService struct construction
    // -----------------------------------------------------------------------

    // PackageService requires a PgPool, so we can only test the struct shape
    // and the logic around parameters. All actual methods are async + DB.

    // -----------------------------------------------------------------------
    // Metadata JSON handling
    // -----------------------------------------------------------------------

    #[test]
    fn test_metadata_json_value_none() {
        let metadata: Option<JsonValue> = None;
        assert!(metadata.is_none());
    }

    #[test]
    fn test_metadata_json_value_some() {
        let val = serde_json::json!({
            "license": "MIT",
            "homepage": "https://example.com",
            "keywords": ["rust", "crate"]
        });
        assert_eq!(val["license"], "MIT");
        assert_eq!(val["keywords"][0], "rust");
    }

    #[test]
    fn test_metadata_complex_structure() {
        let metadata = serde_json::json!({
            "authors": ["Alice", "Bob"],
            "dependencies": {
                "serde": "1.0",
                "tokio": "1.0"
            },
            "build": {
                "features": ["default", "full"],
                "target": "x86_64"
            }
        });
        assert!(metadata["authors"].is_array());
        assert_eq!(metadata["authors"].as_array().unwrap().len(), 2);
        assert_eq!(metadata["dependencies"]["serde"], "1.0");
    }

    #[test]
    fn test_package_version_representative_is_checksum_deterministic() {
        assert!(should_replace_package_version("bbbb", 100, "aaaa", 500));
        assert!(!should_replace_package_version("aaaa", 500, "bbbb", 100));
    }

    #[test]
    fn test_package_version_representative_uses_size_tiebreaker() {
        assert!(should_replace_package_version("aaaa", 500, "aaaa", 100));
        assert!(!should_replace_package_version("aaaa", 100, "aaaa", 500));
        assert!(!should_replace_package_version("aaaa", 100, "aaaa", 100));
    }

    #[tokio::test]
    async fn test_package_size_tracks_deterministic_version_representative() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };

        let service = PackageService::new(fx.pool.clone());
        let package = "multi-asset-package";
        let version = "1.0.0";
        let checksum_b = "b".repeat(64);
        let checksum_a = "a".repeat(64);
        let checksum_c = "c".repeat(64);

        service
            .create_or_update_from_artifact(
                fx.repo_id,
                package,
                version,
                900,
                &checksum_b,
                None,
                None,
            )
            .await
            .expect("insert first representative");
        service
            .create_or_update_from_artifact(
                fx.repo_id,
                package,
                version,
                300,
                &checksum_a,
                None,
                None,
            )
            .await
            .expect("replace with lower checksum representative");
        service
            .create_or_update_from_artifact(
                fx.repo_id,
                package,
                version,
                100,
                &checksum_c,
                None,
                None,
            )
            .await
            .expect("ignore later non-representative asset");

        let row: (i64, i64, String) = sqlx::query_as(
            r#"
            SELECT p.size_bytes, pv.size_bytes, pv.checksum_sha256
            FROM packages p
            JOIN package_versions pv ON pv.package_id = p.id
            WHERE p.repository_id = $1
              AND p.name = $2
              AND pv.version = $3
            "#,
        )
        .bind(fx.repo_id)
        .bind(package)
        .bind(version)
        .fetch_one(&fx.pool)
        .await
        .expect("query deterministic package representative");

        fx.teardown().await;

        assert_eq!(row.0, 300);
        assert_eq!(row.1, 300);
        assert_eq!(row.2, checksum_a);
    }

    #[tokio::test]
    async fn test_repeat_upsert_same_version_is_idempotent() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };

        let service = PackageService::new(fx.pool.clone());
        let package = "idempotent-package";
        let version = "1.0.0";
        let checksum = "d".repeat(64);

        // Same (name, version, size, checksum) twice — the shape of a proxy
        // cache-miss refetch (#2110). Both calls must succeed and collapse
        // into one packages row and one package_versions row.
        for _ in 0..2 {
            service
                .create_or_update_from_artifact(
                    fx.repo_id, package, version, 512, &checksum, None, None,
                )
                .await
                .expect("upsert package from artifact");
        }

        let (pkg_rows, ver_rows, pkg_version, pkg_size): (i64, i64, String, i64) = sqlx::query_as(
            r#"
                SELECT COUNT(DISTINCT p.id), COUNT(pv.id), MIN(p.version), MIN(p.size_bytes)
                FROM packages p
                JOIN package_versions pv ON pv.package_id = p.id
                WHERE p.repository_id = $1 AND p.name = $2
                "#,
        )
        .bind(fx.repo_id)
        .bind(package)
        .fetch_one(&fx.pool)
        .await
        .expect("count catalog rows");

        fx.teardown().await;

        assert_eq!(pkg_rows, 1);
        assert_eq!(ver_rows, 1);
        assert_eq!(pkg_version, version);
        assert_eq!(pkg_size, 512);
    }

    #[tokio::test]
    async fn test_older_version_does_not_downgrade_package_row() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };

        let service = PackageService::new(fx.pool.clone());
        let package = "gated-package";
        let checksum = "e".repeat(64);

        // Publish 2.0.0 first, then a backfill of 1.0.0: the packages row
        // must keep reflecting the latest version (the catalog order gate),
        // while both versions get package_versions rows. A later 3.0.0 must
        // bump the row.
        for (version, size) in [("2.0.0", 200_i64), ("1.0.0", 100), ("3.0.0", 300)] {
            service
                .create_or_update_from_artifact(
                    fx.repo_id, package, version, size, &checksum, None, None,
                )
                .await
                .expect("upsert package version");

            let latest: (String, i64) = sqlx::query_as(
                r#"SELECT version, size_bytes FROM packages WHERE repository_id = $1 AND name = $2"#,
            )
            .bind(fx.repo_id)
            .bind(package)
            .fetch_one(&fx.pool)
            .await
            .expect("read package row");

            // After the 1.0.0 backfill the row must still say 2.0.0.
            let expected = if version == "1.0.0" {
                ("2.0.0", 200)
            } else {
                (version, size)
            };
            assert_eq!((latest.0.as_str(), latest.1), expected);
        }

        let ver_rows: (i64,) = sqlx::query_as(
            r#"
            SELECT COUNT(*) FROM package_versions pv
            JOIN packages p ON p.id = pv.package_id
            WHERE p.repository_id = $1 AND p.name = $2
            "#,
        )
        .bind(fx.repo_id)
        .bind(package)
        .fetch_one(&fx.pool)
        .await
        .expect("count version rows");

        fx.teardown().await;

        assert_eq!(ver_rows.0, 3);
    }

    /// #7660: a prerelease never replaces a release as Latest, whichever is
    /// published first, and a package with only prereleases shows its newest.
    #[tokio::test]
    async fn prerelease_does_not_replace_a_release_as_latest_7660() {
        use crate::api::handlers::test_db_helpers as tdh;

        for (format, published, want) in [
            ("npm", &["1.0.0", "1.0.0-rc.1"][..], "1.0.0"),
            ("npm", &["1.0.0-rc.1", "1.0.0"], "1.0.0"),
            ("npm", &["1.10.0", "2.0.0-beta.1"], "1.10.0"),
            (
                "npm",
                &["1.0.0-beta.2", "1.0.0-beta.10", "1.0.0-beta.9"],
                "1.0.0-beta.10",
            ),
            ("maven", &["2.0", "2.0-rc1"], "2.0"),
            ("pypi", &["1.0", "1.1rc1"], "1.0"),
            ("debian", &["1.0", "1.0-1"], "1.0-1"),
            ("rpm", &["1.0", "1.0-1"], "1.0-1"),
            // An older version published later does not become Latest. Only
            // container tags go by the time of the push (#7676).
            ("maven", &["2.0", "1.0"], "2.0"),
            ("rpm", &["2.0-1", "1.0-1"], "2.0-1"),
            ("conda", &["2.0", "1.0"], "2.0"),
            ("generic", &["2.0.0", "1.0.0"], "2.0.0"),
        ] {
            let Some(fx) = tdh::Fixture::setup("local", format).await else {
                return;
            };
            let service = PackageService::new(fx.pool.clone());
            for (i, version) in published.iter().enumerate() {
                service
                    .create_or_update_from_artifact(
                        fx.repo_id,
                        "pre-package",
                        version,
                        1,
                        &format!("{i:064}"),
                        None,
                        None,
                    )
                    .await
                    .expect("publish");
            }
            let row = tdh::catalog_row(&fx.pool, fx.repo_id, "pre-package").await;
            fx.teardown().await;

            let row = row.expect("catalog row");
            assert_eq!(row.version, want, "{format}: {published:?}");
            assert_eq!(row.versions.len(), published.len(), "every version is kept");
        }
    }

    /// #7676: Latest of a container package is its highest version tag, else
    /// the tag pushed last, with that tag's size. In a Remote a pulled tag is
    /// not a push, so the order of the pulls makes no difference.
    #[tokio::test]
    async fn docker_latest_is_the_highest_version_tag_or_the_newest_push_7676() {
        use crate::api::handlers::test_db_helpers as tdh;

        for (repo_type, tags, want) in [
            ("local", &["2.0.0", "sha-abc", "2.1.0"][..], "2.1.0"),
            (
                "local",
                &["2.1.0", "latest", "sha-abc", "20240101"],
                "2.1.0",
            ),
            ("local", &["1", "latest", "r7"], "1"),
            ("local", &["3.0.0", "2.9.9"], "3.0.0"),
            ("local", &["3.0.0", "4.0.0-rc1"], "3.0.0"),
            ("local", &["sha-b", "latest", "sha-a"], "sha-a"),
            ("remote", &["3.0.0", "2.9.9", "latest"], "3.0.0"),
            ("remote", &["stable", "edge"], "stable"),
            ("remote", &["edge", "stable"], "stable"),
        ] {
            let Some(fx) = tdh::Fixture::setup(repo_type, "docker").await else {
                return;
            };
            let service = PackageService::new(fx.pool.clone());
            for (i, tag) in tags.iter().enumerate() {
                service
                    .create_or_update_from_artifact(
                        fx.repo_id,
                        "demo",
                        tag,
                        i as i64 + 1,
                        &format!("{i:064}"),
                        None,
                        None,
                    )
                    .await
                    .expect("catalog the tag");
            }
            let latest: (String, i64) = sqlx::query_as(
                "SELECT version, size_bytes FROM packages WHERE repository_id = $1 AND name = 'demo'",
            )
            .bind(fx.repo_id)
            .fetch_one(&fx.pool)
            .await
            .expect("catalog row");
            fx.teardown().await;

            let size = tags.iter().position(|t| *t == want).expect("tag") as i64 + 1;
            assert_eq!(latest, (want.to_string(), size), "{repo_type}: {tags:?}");
        }
    }

    /// #5641: `packages.version` / `package_versions.version` were
    /// `VARCHAR(128)` (211). A PyPI PEP 440 local version longer than that
    /// uploaded and served, but the best-effort catalog upsert failed with
    /// `value too long for type character varying(128)`, so the version was
    /// silently missing from `GET /api/v1/packages/{id}/versions`. Both
    /// columns are `TEXT` now, so the version is cataloged whole.
    #[tokio::test]
    async fn test_long_version_is_cataloged_whole() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "pypi").await else {
            return;
        };

        let service = PackageService::new(fx.pool.clone());
        let package = "long-version-package";
        // A local version segment is `[A-Za-z0-9._]`, so a long one is a valid
        // version, not a malformed coordinate.
        let version = format!("1.0.0+{}", "a".repeat(150));
        assert!(version.len() > 128, "the fixture must exceed the old bound");
        let checksum = "f".repeat(64);

        service
            .create_or_update_from_artifact(
                fx.repo_id, package, &version, 512, &checksum, None, None,
            )
            .await
            .expect("a version past the old VARCHAR(128) must still be cataloged");

        let stored: (String, String) = sqlx::query_as(
            r#"
            SELECT p.version, pv.version
            FROM packages p
            JOIN package_versions pv ON pv.package_id = p.id
            WHERE p.repository_id = $1 AND p.name = $2
            "#,
        )
        .bind(fx.repo_id)
        .bind(package)
        .fetch_one(&fx.pool)
        .await
        .expect("read the catalog row back");

        fx.teardown().await;

        assert_eq!(stored.0, version);
        assert_eq!(stored.1, version);
    }

    // -----------------------------------------------------------------------
    // Parameter validation concepts
    // -----------------------------------------------------------------------

    #[test]
    fn test_description_optional() {
        let description: Option<&str> = None;
        assert!(description.is_none());

        let description: &str = "A useful library";
        assert_eq!(description, "A useful library");
    }

    #[test]
    fn test_uuid_generation() {
        // Verify UUIDs are unique (as used for repository_id, etc.)
        let id1 = Uuid::new_v4();
        let id2 = Uuid::new_v4();
        assert_ne!(id1, id2);
    }

    #[test]
    fn test_package_name_version_format() {
        let name = "my-crate";
        let version = "1.2.3";
        let repository_id = Uuid::new_v4();
        let log_msg = format!(
            "Failed to populate package record for {name}@{version} in repo {repository_id}"
        );
        assert!(log_msg.contains("my-crate@1.2.3"));
        assert!(log_msg.contains(&repository_id.to_string()));
    }
}

// ---------------------------------------------------------------------------
// #3659 / #3660: backfill coordinates, catalog prune, catalog backfill.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod catalog_maintenance_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;

    /// #4633: a Maven version's size is the sum of the live files directly
    /// in its version directory. A soft-deleted file, a file in a deeper
    /// directory and a file in a directory that only matches as a LIKE
    /// wildcard (`_`) do not count, and the admin catalog backfill, which
    /// replays every file through the single-file upsert, ends on the sum too.
    #[tokio::test]
    async fn maven_version_size_is_the_total_of_its_directory_4633() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let (repo_id, _key, dir) = tdh::create_repo(&pool, "local", "maven").await;
        let rows: [(&str, i64, bool); 6] = [
            ("org/x4633/lib/1_0/lib-1_0.jar", 1000, false),
            ("org/x4633/lib/1_0/lib-1_0.pom", 20, false),
            ("org/x4633/lib/1_0/lib-1_0-sources.jar", 300, false),
            ("org/x4633/lib/1_0/lib-1_0-javadoc.jar", 4000, true),
            ("org/x4633/lib/1_0/nested/extra.jar", 50000, false),
            ("org/x4633/lib/1a0/lib-1a0.jar", 600000, false),
        ];
        for (i, (path, size, deleted)) in rows.iter().enumerate() {
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, is_deleted) \
                 VALUES ($1, $2, 'lib', '1_0', $3, $4, 'application/octet-stream', $2, $5)",
            )
            .bind(repo_id)
            .bind(path)
            .bind(size)
            .bind(format!("{i:064}"))
            .bind(deleted)
            .execute(&pool)
            .await
            .expect("seed artifact");
        }
        let svc = PackageService::new(pool.clone());
        // Register the version from its smallest file, as the old rule would
        // have left it, then recompute.
        svc.create_or_update_from_artifact(
            repo_id,
            "org.x4633:lib",
            "1_0",
            20,
            &format!("{:064}", 1),
            None,
            None,
        )
        .await
        .expect("register version");
        svc.try_set_version_size_to_directory_total(
            repo_id,
            "org.x4633:lib",
            "1_0",
            "org/x4633/lib/1_0/",
        )
        .await;
        let read = |pool: sqlx::PgPool| async move {
            sqlx::query_as::<_, (i64, i64)>(
                "SELECT pv.size_bytes, p.size_bytes FROM packages p \
                 JOIN package_versions pv ON pv.package_id = p.id \
                 WHERE p.repository_id = $1 AND p.name = 'org.x4633:lib' AND pv.version = '1_0'",
            )
            .bind(repo_id)
            .fetch_one(&pool)
            .await
            .expect("catalog row")
        };
        let after_publish = read(pool.clone()).await;
        let report = svc.backfill_catalog(Some(repo_id)).await;
        let after_backfill = read(pool.clone()).await;

        tdh::cleanup_member_repo(&pool, repo_id, &dir).await;

        assert_eq!(after_publish, (1320, 1320), "jar + pom + sources");
        assert!(report.is_ok(), "{report:?}");
        assert_eq!(
            after_backfill.0, 1320,
            "the backfill must end on the sum too"
        );
    }

    // -- backfill_catalog_coordinates (pure) --------------------------------

    #[test]
    fn coordinates_default_to_the_artifact_name_and_version() {
        assert_eq!(
            backfill_catalog_coordinates(
                "alpine",
                "main/x86_64/curl-8.0-r0.apk",
                "curl",
                Some("8.0-r0")
            ),
            Some(("curl".to_string(), "8.0-r0".to_string()))
        );
    }

    #[test]
    fn coordinates_are_none_without_a_version() {
        assert_eq!(
            backfill_catalog_coordinates("rpm", "packages/x.rpm", "x", None),
            None
        );
        assert_eq!(
            backfill_catalog_coordinates("rpm", "packages/x.rpm", "x", Some("   ")),
            None
        );
    }

    #[test]
    fn sbt_coordinates_come_from_the_ivy_path_not_the_filename() {
        assert_eq!(
            backfill_catalog_coordinates(
                "sbt",
                "com.example/my-lib_2.13/1.0.0/jars/my-lib_2.13-1.0.0.jar",
                "my-lib_2.13-1.0.0",
                Some("1.0.0"),
            ),
            Some(("com.example/my-lib_2.13".to_string(), "1.0.0".to_string()))
        );
    }

    #[test]
    fn maven_coordinates_carry_the_group_id_the_handler_registers() {
        // `artifacts.name` is the bare artifactId; only the path has the group.
        assert_eq!(
            backfill_catalog_coordinates(
                "maven",
                "com/acme/tools/widget/1.2.3/widget-1.2.3.jar",
                "widget",
                Some("1.2.3"),
            ),
            Some(("com.acme.tools:widget".to_string(), "1.2.3".to_string()))
        );
    }

    #[test]
    fn maven_classified_and_sidecar_assets_collapse_onto_one_version() {
        // Every asset of one release is the same catalog version, so the pom
        // and the sources jar must not open rows of their own.
        let expected = Some(("com.acme:widget".to_string(), "1.2.3".to_string()));
        for path in [
            "com/acme/widget/1.2.3/widget-1.2.3.jar",
            "com/acme/widget/1.2.3/widget-1.2.3.pom",
            "com/acme/widget/1.2.3/widget-1.2.3-sources.jar",
        ] {
            assert_eq!(
                backfill_catalog_coordinates("maven", path, "widget", Some("1.2.3")),
                expected,
                "{path}"
            );
        }
    }

    #[test]
    fn gradle_uses_the_same_maven_layout() {
        assert_eq!(
            backfill_catalog_coordinates(
                "gradle",
                "com/acme/widget/1.2.3/widget-1.2.3.jar",
                "widget",
                Some("1.2.3"),
            ),
            Some(("com.acme:widget".to_string(), "1.2.3".to_string()))
        );
    }

    #[test]
    fn maven_repository_metadata_is_not_a_package() {
        // `parse_coordinates` would happily read `com/acme/widget` as
        // `com:acme` at version `widget`, so these are rejected up front.
        for path in [
            "com/acme/widget/maven-metadata.xml",
            "com/acme/widget/maven-metadata-local.xml",
            "com/acme/widget/1.2.3/maven-metadata.xml",
        ] {
            assert_eq!(
                backfill_catalog_coordinates("maven", path, "widget", Some("1.2.3")),
                None,
                "{path}"
            );
        }
    }

    #[test]
    fn maven_checksums_and_signatures_are_not_packages() {
        for path in [
            "com/acme/widget/1.2.3/widget-1.2.3.jar.sha1",
            "com/acme/widget/1.2.3/widget-1.2.3.jar.md5",
            "com/acme/widget/1.2.3/widget-1.2.3.pom.sha256",
            "com/acme/widget/1.2.3/widget-1.2.3.jar.asc",
        ] {
            assert_eq!(
                backfill_catalog_coordinates("maven", path, "widget", Some("1.2.3")),
                None,
                "{path}"
            );
        }
    }

    #[test]
    fn maven_catalog_coordinates_skip_files_outside_the_gav_layout_6271() {
        assert_eq!(
            maven_catalog_coordinates("com/acme/widget/1.2.3/widget-1.2.3.jar"),
            Some((
                "com.acme:widget".to_string(),
                "1.2.3".to_string(),
                Some("com/acme/widget/1.2.3/"),
            ))
        );
        for path in [
            "com/myDomain/notes.txt",
            "com/acme/widget/1.2.3/_remote.repositories",
            "com/acme/widget/resolver-status.properties",
            "com/acme/widget/1.2.3/widget-1.2.3.jar.sha1",
            "com/acme/widget/maven-metadata.xml",
        ] {
            assert_eq!(maven_catalog_coordinates(path), None, "{path}");
            assert_eq!(
                backfill_catalog_coordinates("maven", path, "com", Some("myDomain")),
                None,
                "{path}"
            );
        }
    }

    #[test]
    fn maven_prefers_the_directory_version_over_the_artifact_row() {
        // A snapshot asset's row version can be the timestamped build
        // (#3064); the handler registers the directory version.
        assert_eq!(
            backfill_catalog_coordinates(
                "maven",
                "com/acme/widget/1.2.3-SNAPSHOT/widget-1.2.3-20260101.101010-1.jar",
                "widget",
                Some("1.2.3-20260101.101010-1"),
            ),
            Some(("com.acme:widget".to_string(), "1.2.3-SNAPSHOT".to_string()))
        );
    }

    #[test]
    fn protobuf_label_index_rows_are_not_packages() {
        assert_eq!(
            backfill_catalog_coordinates(
                "protobuf",
                "acme/widgets/_labels",
                "acme/widgets",
                Some("_labels")
            ),
            None
        );
    }

    // -- prune_catalog_for_purged_artifact (DB) -----------------------------

    /// Seed one artifact plus its catalog rows and return the checksum.
    async fn seed(fx: &tdh::Fixture, name: &str, version: &str) -> String {
        use sha2::{Digest, Sha256};
        let checksum = format!("{:x}", Sha256::digest(format!("{name}@{version}")));

        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, $3, $4, 1, $5, 'application/octet-stream', $2)",
        )
        .bind(fx.repo_id)
        .bind(format!("{name}/{version}/asset.bin"))
        .bind(name)
        .bind(version)
        .bind(&checksum)
        .execute(&fx.pool)
        .await
        .expect("seed artifact");

        PackageService::new(fx.pool.clone())
            .create_or_update_from_artifact(fx.repo_id, name, version, 1, &checksum, None, None)
            .await
            .expect("seed catalog row");

        checksum
    }

    async fn catalog_counts(fx: &tdh::Fixture) -> (i64, i64) {
        sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM packages WHERE repository_id = $1), \
                    (SELECT COUNT(*) FROM package_versions pv \
                     JOIN packages p ON p.id = pv.package_id WHERE p.repository_id = $1)",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("count catalog rows")
    }

    async fn prune(fx: &tdh::Fixture, checksum: &str) -> CatalogPrune {
        let mut conn = fx.pool.acquire().await.expect("acquire");
        prune_catalog_for_purged_artifact(&mut conn, fx.repo_id, checksum)
            .await
            .expect("prune catalog")
    }

    /// A soft delete must leave the catalog rows alone (the read filter hides
    /// them, and a restore has to be able to bring them back); only the hard
    /// delete the storage GC performs may prune them.
    #[tokio::test]
    async fn prune_only_fires_once_the_artifact_row_is_really_gone() {
        let Some(fx) = tdh::Fixture::setup("local", "helm").await else {
            return;
        };
        let checksum = seed(&fx, "pruned-chart", "1.0.0").await;

        // Soft delete: the row is still there, so nothing is pruned.
        sqlx::query("UPDATE artifacts SET is_deleted = true WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("soft delete");
        let soft = prune(&fx, &checksum).await;
        let after_soft = catalog_counts(&fx).await;

        // Hard delete (what the GC does) then prune: both rows go.
        sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("hard delete");
        let hard = prune(&fx, &checksum).await;
        let after_hard = catalog_counts(&fx).await;

        fx.teardown().await;

        assert_eq!(
            soft,
            CatalogPrune::default(),
            "a soft delete prunes nothing"
        );
        assert_eq!(after_soft, (1, 1));
        assert_eq!(
            hard,
            CatalogPrune {
                versions_removed: 1,
                packages_removed: 1
            }
        );
        assert_eq!(after_hard, (0, 0));
    }

    /// Purging one version of a multi-version package removes that version
    /// row and keeps the package row.
    #[tokio::test]
    async fn prune_keeps_the_package_while_another_version_survives() {
        let Some(fx) = tdh::Fixture::setup("local", "helm").await else {
            return;
        };
        let old = seed(&fx, "kept-chart", "1.0.0").await;
        let _new = seed(&fx, "kept-chart", "2.0.0").await;

        sqlx::query("DELETE FROM artifacts WHERE repository_id = $1 AND checksum_sha256 = $2")
            .bind(fx.repo_id)
            .bind(&old)
            .execute(&fx.pool)
            .await
            .expect("hard delete one version");
        let pruned = prune(&fx, &old).await;
        let counts = catalog_counts(&fx).await;

        fx.teardown().await;

        assert_eq!(
            pruned,
            CatalogPrune {
                versions_removed: 1,
                packages_removed: 0
            }
        );
        assert_eq!(counts, (1, 1));
    }

    // -- versions with several files (#7678) --------------------------------

    /// Two files of `name` 1.0.0, without a catalog row. Returns their
    /// checksums; the first sorts lower, so it is the one a catalog row keeps.
    async fn seed_two_files_7678(fx: &tdh::Fixture, name: &str, files: [&str; 2]) -> [String; 2] {
        let checksums = ["a".repeat(64), "b".repeat(64)];
        for (file, checksum) in files.into_iter().zip(&checksums) {
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, $3, '1.0.0', 1, $4, 'application/octet-stream', $2)",
            )
            .bind(fx.repo_id)
            .bind(format!("{name}/1.0.0/{file}"))
            .bind(name)
            .bind(checksum)
            .execute(&fx.pool)
            .await
            .expect("seed file");
        }
        checksums
    }

    async fn set_file_deleted_7678(fx: &tdh::Fixture, checksum: &str, deleted: bool) {
        sqlx::query(
            "UPDATE artifacts SET is_deleted = $3 \
             WHERE repository_id = $1 AND checksum_sha256 = $2",
        )
        .bind(fx.repo_id)
        .bind(checksum)
        .bind(deleted)
        .execute(&fx.pool)
        .await
        .expect("set is_deleted");
    }

    /// A version stays listed while one of its files is live, whichever file
    /// the catalog row records, and a purge keeps the row for the file that is
    /// left.
    #[tokio::test]
    async fn version_stays_listed_while_one_file_is_live_7678() {
        let Some(fx) = tdh::Fixture::setup("local", "pypi").await else {
            return;
        };
        let [recorded, other] = seed_two_files_7678(
            &fx,
            "demo",
            ["demo-1.0.0-py3-none-any.whl", "demo-1.0.0.tar.gz"],
        )
        .await;
        let service = PackageService::new(fx.pool.clone());
        for checksum in [&other, &recorded] {
            service
                .create_or_update_from_artifact(
                    fx.repo_id, "demo", "1.0.0", 1, checksum, None, None,
                )
                .await
                .expect("register file");
        }
        let listed = vec!["1.0.0".to_string()];

        set_file_deleted_7678(&fx, &recorded, true).await;
        let recorded_deleted = listed_versions(&fx, "demo").await;
        let package_listed = package_is_listed(&fx, "demo").await;
        // The file that is left is held: nothing of the version is servable.
        set_quarantine(&fx, Some("quarantined"), "NULL").await;
        let rest_held = listed_versions(&fx, "demo").await;
        set_quarantine(&fx, None, "NULL").await;
        set_file_deleted_7678(&fx, &other, true).await;
        let both_deleted = listed_versions(&fx, "demo").await;
        set_file_deleted_7678(&fx, &other, false).await;

        let mut purges = Vec::new();
        for checksum in [&recorded, &other] {
            sqlx::query("DELETE FROM artifacts WHERE repository_id = $1 AND checksum_sha256 = $2")
                .bind(fx.repo_id)
                .bind(checksum)
                .execute(&fx.pool)
                .await
                .expect("purge file");
            let pruned = prune(&fx, checksum).await;
            purges.push((pruned.versions_removed, listed_versions(&fx, "demo").await));
        }
        let counts = catalog_counts(&fx).await;
        fx.teardown().await;

        assert_eq!(recorded_deleted, listed, "the other file is still live");
        assert!(package_listed);
        assert!(rest_held.is_empty(), "a held file does not list a version");
        assert!(both_deleted.is_empty(), "no file is live");
        assert_eq!(purges, vec![(0, listed), (1, vec![])]);
        assert_eq!(counts, (0, 0), "the last purge removes the catalog rows");
    }

    /// A Helm `.prov` left behind is not a file that keeps a version listed.
    #[tokio::test]
    async fn sidecar_does_not_keep_a_version_listed_7678() {
        let Some(fx) = tdh::Fixture::setup("local", "helm").await else {
            return;
        };
        let [chart, _prov] =
            seed_two_files_7678(&fx, "app", ["app-1.0.0.tgz", "app-1.0.0.tgz.prov"]).await;
        PackageService::new(fx.pool.clone())
            .create_or_update_from_artifact(fx.repo_id, "app", "1.0.0", 1, &chart, None, None)
            .await
            .expect("register chart");
        let before = listed_versions(&fx, "app").await;
        set_file_deleted_7678(&fx, &chart, true).await;
        let after = listed_versions(&fx, "app").await;
        fx.teardown().await;

        assert_eq!(before, vec!["1.0.0".to_string()]);
        assert!(after.is_empty(), "only the provenance file is left");
    }

    // -- backfill_catalog (DB) ---------------------------------------------

    /// Artifacts published before a format's registration landed must be
    /// reconstructible into catalog rows, idempotently.
    #[tokio::test]
    async fn backfill_registers_preexisting_artifacts_and_is_idempotent() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        // An artifact row with no catalog row at all: exactly what a
        // pre-upgrade publish left behind.
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, 'curl', '8.0-r0', 42, $3, 'application/octet-stream', $2)",
        )
        .bind(fx.repo_id)
        .bind("main/x86_64/curl-8.0-r0.apk")
        .bind("c".repeat(64))
        .execute(&fx.pool)
        .await
        .expect("seed pre-upgrade artifact");

        let service = PackageService::new(fx.pool.clone());
        let first = service
            .backfill_catalog(Some(fx.repo_id))
            .await
            .expect("backfill");
        let after_first = catalog_counts(&fx).await;
        let _second = service
            .backfill_catalog(Some(fx.repo_id))
            .await
            .expect("re-run backfill");
        let after_second = catalog_counts(&fx).await;
        let row = tdh::catalog_row(&fx.pool, fx.repo_id, "curl").await;

        fx.teardown().await;

        assert!(
            first.artifacts_scanned >= 1,
            "the walk must reach the seeded artifact"
        );
        assert_eq!(first.artifacts_failed, 0);
        assert_eq!(after_first, (1, 1));
        assert_eq!(after_second, after_first, "the backfill must be idempotent");
        let row = row.expect("the backfill must write a packages row");
        assert_eq!(row.version, "8.0-r0");
        assert_eq!(row.versions, vec!["8.0-r0".to_string()]);
    }

    /// Rows with no derivable coordinates are skipped rather than registered
    /// under a filename or an empty version.
    #[tokio::test]
    async fn backfill_skips_rows_without_package_coordinates() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, size_bytes, \
             checksum_sha256, content_type, storage_key) \
             VALUES ($1, $2, 'APKINDEX.tar.gz', 1, $3, 'application/octet-stream', $2)",
        )
        .bind(fx.repo_id)
        .bind("main/x86_64/APKINDEX.tar.gz")
        .bind("d".repeat(64))
        .execute(&fx.pool)
        .await
        .expect("seed versionless artifact");

        let report = PackageService::new(fx.pool.clone())
            .backfill_catalog(Some(fx.repo_id))
            .await
            .expect("backfill");
        let counts = catalog_counts(&fx).await;

        fx.teardown().await;

        assert!(report.artifacts_skipped >= 1);
        assert_eq!(counts, (0, 0), "a versionless row must not be catalogued");
    }

    /// An artifact the registry refuses to serve must not be advertised on the
    /// Packages page. A rejected verdict is terminal, and nothing removes a
    /// catalog row once the backfill has written it.
    #[tokio::test]
    async fn backfill_leaves_quarantined_and_rejected_artifacts_uncatalogued() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        for (name, checksum, status) in [
            ("held", "e", "quarantined"),
            ("doomed", "f", "rejected"),
            ("fine", "a", "released"),
        ] {
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, quarantine_status) \
                 VALUES ($1, $2, $3, '1.0-r0', 7, $4, 'application/octet-stream', $2, $5)",
            )
            .bind(fx.repo_id)
            .bind(format!("main/x86_64/{name}-1.0-r0.apk"))
            .bind(name)
            .bind(checksum.repeat(64))
            .bind(status)
            .execute(&fx.pool)
            .await
            .expect("seed artifact");
        }

        PackageService::new(fx.pool.clone())
            .backfill_catalog(Some(fx.repo_id))
            .await
            .expect("backfill");
        let held = tdh::catalog_row(&fx.pool, fx.repo_id, "held").await;
        let doomed = tdh::catalog_row(&fx.pool, fx.repo_id, "doomed").await;
        let fine = tdh::catalog_row(&fx.pool, fx.repo_id, "fine").await;

        fx.teardown().await;

        assert!(held.is_none(), "a quarantined artifact must not be listed");
        assert!(doomed.is_none(), "a rejected artifact must not be listed");
        assert!(
            fine.is_some(),
            "a released artifact must still be catalogued"
        );
    }

    /// A timed quarantine that has run out is servable again, so it is a
    /// package again — the same escape hatch the download paths apply.
    #[tokio::test]
    async fn backfill_catalogues_an_expired_quarantine() {
        let Some(fx) = tdh::Fixture::setup("local", "alpine").await else {
            return;
        };
        sqlx::query(
            "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
             checksum_sha256, content_type, storage_key, quarantine_status, quarantine_until) \
             VALUES ($1, $2, 'expired', '1.0-r0', 7, $3, 'application/octet-stream', $2, \
             'quarantined', NOW() - INTERVAL '1 hour')",
        )
        .bind(fx.repo_id)
        .bind("main/x86_64/expired-1.0-r0.apk")
        .bind("b".repeat(64))
        .execute(&fx.pool)
        .await
        .expect("seed expired quarantine");

        PackageService::new(fx.pool.clone())
            .backfill_catalog(Some(fx.repo_id))
            .await
            .expect("backfill");
        let row = tdh::catalog_row(&fx.pool, fx.repo_id, "expired").await;

        fx.teardown().await;

        assert!(
            row.is_some(),
            "an elapsed quarantine no longer withholds the artifact"
        );
    }

    /// Maven's group is only in the path, so a row-only walk would open a
    /// second, group-less package beside the handler's (#2723).
    #[tokio::test]
    async fn backfill_registers_maven_under_group_and_artifact_id() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        for (path, checksum) in [
            ("com/acme/widget/1.2.3/widget-1.2.3.jar", "a"),
            ("com/acme/widget/1.2.3/widget-1.2.3.pom", "b"),
        ] {
            sqlx::query(
                "INSERT INTO artifacts (repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, 'widget', '1.2.3', 9, $3, 'application/octet-stream', $2)",
            )
            .bind(fx.repo_id)
            .bind(path)
            .bind(checksum.repeat(64))
            .execute(&fx.pool)
            .await
            .expect("seed maven asset");
        }

        PackageService::new(fx.pool.clone())
            .backfill_catalog(Some(fx.repo_id))
            .await
            .expect("backfill");
        let qualified = tdh::catalog_row(&fx.pool, fx.repo_id, "com.acme:widget").await;
        let bare = tdh::catalog_row(&fx.pool, fx.repo_id, "widget").await;
        let counts = catalog_counts(&fx).await;

        fx.teardown().await;

        let qualified = qualified.expect("maven registers under groupId:artifactId");
        assert_eq!(qualified.versions, vec!["1.2.3".to_string()]);
        assert!(bare.is_none(), "the bare artifactId must not open a row");
        assert_eq!(
            counts,
            (1, 1),
            "the jar and its pom are one package at one version"
        );
    }

    // -- catalog liveness vs quarantine (#4196) -----------------------------
    //
    // The read-side predicates the Packages page uses must agree with the
    // download path and the backfill on what "live" means: a held or rejected
    // artifact is not live, a released one (or one whose timed hold elapsed)
    // is. Before #4196 the read side filtered on `is_deleted` alone, so a
    // held upload was listed from publish time and never delisted on
    // rejection, and a release never re-listed.

    /// Evaluate `live_package_version_predicate()` exactly the way the
    /// Packages-page version listing does: `pv`, `p` and `r` in scope,
    /// catalog rows joined to their repository.
    async fn listed_versions(fx: &tdh::Fixture, name: &str) -> Vec<String> {
        let live_versions = live_package_version_predicate();
        // AssertSqlSafe: the interpolated fragment is built from a `const
        // &str` predicate — no runtime input reaches the SQL text.
        sqlx::query_scalar(sqlx::AssertSqlSafe(&*format!(
            r#"
            SELECT pv.version
            FROM package_versions pv
            JOIN packages p ON p.id = pv.package_id
            JOIN repositories r ON r.id = p.repository_id
            WHERE p.repository_id = $1 AND p.name = $2
              AND {live_versions}
            ORDER BY pv.version
            "#
        )))
        .bind(fx.repo_id)
        .bind(name)
        .fetch_all(&fx.pool)
        .await
        .expect("evaluate liveness predicate")
    }

    /// Evaluate `live_package_predicate()` the way the Packages-page listing
    /// does: the package is visible while at least one version is live.
    async fn package_is_listed(fx: &tdh::Fixture, name: &str) -> bool {
        let live_packages = live_package_predicate();
        // AssertSqlSafe: the interpolated fragment is built from a `const
        // &str` predicate — no runtime input reaches the SQL text.
        sqlx::query_scalar(sqlx::AssertSqlSafe(&*format!(
            r#"
            SELECT EXISTS (
                SELECT 1
                FROM packages p
                JOIN repositories r ON r.id = p.repository_id
                WHERE p.repository_id = $1 AND p.name = $2
                  AND {live_packages}
            )
            "#
        )))
        .bind(fx.repo_id)
        .bind(name)
        .fetch_one(&fx.pool)
        .await
        .expect("evaluate package liveness predicate")
    }

    /// Set the quarantine state of every artifact in the fixture repository.
    async fn set_quarantine(fx: &tdh::Fixture, status: Option<&str>, until_sql: &str) {
        // AssertSqlSafe: `until_sql` is a test-local string literal chosen
        // from three constants below; no runtime input reaches the SQL text.
        sqlx::query(sqlx::AssertSqlSafe(&*format!(
            "UPDATE artifacts SET quarantine_status = $1, quarantine_until = {until_sql} \
             WHERE repository_id = $2"
        )))
        .bind(status)
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("set quarantine state");
    }

    /// The full publish → hold → reject → release lifecycle through the
    /// read-side predicate (#4196). The catalog rows are written at publish
    /// time (as the 21 format handlers do) and never touched again: every
    /// visibility change must come from the predicate.
    #[tokio::test]
    async fn liveness_follows_quarantine_transitions_without_catalog_writes() {
        let Some(fx) = tdh::Fixture::setup("local", "helm").await else {
            return;
        };
        seed(&fx, "lifecycle-chart", "1.0.0").await;
        assert_eq!(
            listed_versions(&fx, "lifecycle-chart").await,
            vec!["1.0.0".to_string()],
            "a plain published package is listed"
        );

        // Upload hold applied at publish time (quarantined, hold in future):
        // not live, so the Packages page must not show it.
        set_quarantine(&fx, Some("quarantined"), "NOW() + INTERVAL '1 hour'").await;
        assert!(
            listed_versions(&fx, "lifecycle-chart").await.is_empty(),
            "a held upload must not be listed"
        );
        assert!(
            !package_is_listed(&fx, "lifecycle-chart").await,
            "a package whose only version is held must not be listed"
        );

        // Rejection after publish: delisted.
        set_quarantine(&fx, Some("rejected"), "NULL").await;
        assert!(
            listed_versions(&fx, "lifecycle-chart").await.is_empty(),
            "a rejected artifact must be delisted"
        );
        assert!(!package_is_listed(&fx, "lifecycle-chart").await);

        // Release from quarantine: listed again with no catalog write.
        set_quarantine(&fx, Some("released"), "NULL").await;
        assert_eq!(
            listed_versions(&fx, "lifecycle-chart").await,
            vec!["1.0.0".to_string()],
            "a released artifact must be listed again"
        );
        assert!(package_is_listed(&fx, "lifecycle-chart").await);

        fx.teardown().await;
    }

    /// A timed hold that has run out is live again — the same expiry escape
    /// hatch `check_download_allowed` and the backfill apply.
    #[tokio::test]
    async fn liveness_restored_when_timed_hold_elapses() {
        let Some(fx) = tdh::Fixture::setup("local", "helm").await else {
            return;
        };
        seed(&fx, "elapsed-chart", "2.0.0").await;
        set_quarantine(&fx, Some("quarantined"), "NOW() - INTERVAL '1 minute'").await;
        assert_eq!(
            listed_versions(&fx, "elapsed-chart").await,
            vec!["2.0.0".to_string()],
            "an elapsed quarantine no longer withholds the package"
        );
        fx.teardown().await;
    }

    /// A permanent hold (`quarantine_until IS NULL`) never lapses into a
    /// listing, mirroring `check_download_allowed`'s treatment of a
    /// timestamp-less quarantine as blocked.
    #[tokio::test]
    async fn liveness_withheld_for_permanent_hold() {
        let Some(fx) = tdh::Fixture::setup("local", "helm").await else {
            return;
        };
        seed(&fx, "perma-chart", "3.0.0").await;
        set_quarantine(&fx, Some("quarantined"), "NULL").await;
        assert!(
            listed_versions(&fx, "perma-chart").await.is_empty(),
            "a permanent hold must stay unlisted"
        );
        fx.teardown().await;
    }

    /// The remote-repository exemption is unchanged: proxy-cached packages
    /// carry no `artifacts` row at all, so their catalog rows stay listed
    /// regardless of the quarantine arm.
    #[tokio::test]
    async fn liveness_predicate_still_exempts_remote_repositories() {
        let Some(fx) = tdh::Fixture::setup("remote", "maven").await else {
            return;
        };
        // A catalog row with NO backing artifact — the proxy-cache shape.
        PackageService::new(fx.pool.clone())
            .create_or_update_from_artifact(
                fx.repo_id,
                "proxied-lib",
                "1.0.0",
                1,
                &"c".repeat(64),
                None,
                None,
            )
            .await
            .expect("seed remote catalog row");
        assert!(
            package_is_listed(&fx, "proxied-lib").await,
            "remote catalog rows never join `artifacts` and stay listed"
        );
        fx.teardown().await;
    }

    // -- #4191 / #3931: sidecar exclusion and upsert race -------------------

    /// #4191: Go publishes two artifact rows per module version (`.zip` +
    /// `.mod`, plus `.info`), and Helm charts carry a `.prov` sidecar. Only
    /// the archive row may produce catalog coordinates.
    #[test]
    fn backfill_excludes_go_and_helm_sidecar_rows_4191() {
        assert_eq!(
            backfill_catalog_coordinates(
                "go",
                "example.com/mod/@v/v1.0.0.zip",
                "example.com/mod",
                Some("v1.0.0"),
            ),
            Some(("example.com/mod".to_string(), "v1.0.0".to_string()))
        );
        for path in [
            "example.com/mod/@v/v1.0.0.mod",
            "example.com/mod/@v/v1.0.0.info",
        ] {
            assert_eq!(
                backfill_catalog_coordinates("go", path, "example.com/mod", Some("v1.0.0")),
                None,
                "{path}"
            );
        }
        assert!(backfill_catalog_coordinates(
            "helm",
            "charts/mychart-1.0.0.tgz",
            "mychart",
            Some("1.0.0")
        )
        .is_some());
        assert_eq!(
            backfill_catalog_coordinates(
                "helm",
                "charts/mychart-1.0.0.tgz.prov",
                "mychart",
                Some("1.0.0"),
            ),
            None
        );
    }

    /// #4191: with both artifact rows present, the backfill reports the
    /// archive's size — not whichever row the walk happened to hit last.
    /// Pre-fix the `.mod` row wins deterministically here because its
    /// (checksum, size) sorts lower, so this fails red before the fix.
    #[tokio::test]
    async fn backfill_go_module_reports_the_archive_size_4191() {
        let Some(fx) = tdh::Fixture::setup("local", "go").await else {
            return;
        };
        // (checksum, size) ordering puts the `.mod` row first, so the
        // deterministic guard would pick it if the row were considered.
        for (suffix, checksum, size) in [
            ("mod", "0".repeat(64), 350_i64),
            ("zip", "f".repeat(64), 100_000_i64),
        ] {
            sqlx::query(
                "INSERT INTO artifacts \
                 (repository_id, path, name, version, size_bytes, checksum_sha256, content_type, storage_key) \
                 VALUES ($1, $2, 'example.com/mod', 'v1.0.0', $3, $4, 'application/octet-stream', $5)",
            )
            .bind(fx.repo_id)
            .bind(format!("example.com/mod/@v/v1.0.0.{suffix}"))
            .bind(size)
            .bind(checksum)
            .bind(format!("testdata/4191/{suffix}"))
            .execute(&fx.pool)
            .await
            .expect("seed go artifact row");
        }

        PackageService::new(fx.pool.clone())
            .backfill_catalog(Some(fx.repo_id))
            .await
            .expect("backfill");
        let size: i64 = sqlx::query_scalar(
            "SELECT size_bytes FROM packages WHERE repository_id = $1 AND name = 'example.com/mod'",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("packages row for the module");

        fx.teardown().await;

        assert_eq!(size, 100_000, "the catalog reports the archive's size");
    }

    /// #3931: two concurrent publishers of the same (name, version) raced the
    /// upsert CTE into writing `COALESCE(NULL, NULL)` into
    /// `packages.size_bytes NOT NULL` (23502). This loop made that crash
    /// likely within a handful of iterations pre-fix; with the retry both
    /// tasks run clean.
    #[tokio::test]
    async fn concurrent_publish_same_version_never_violates_size_not_null_3931() {
        let Some(fx) = tdh::Fixture::setup("local", "generic").await else {
            return;
        };
        let mut handles = Vec::new();
        for tag in ["a", "b"] {
            let svc = PackageService::new(fx.pool.clone());
            let repo_id = fx.repo_id;
            handles.push(tokio::spawn(async move {
                for i in 0..60_i64 {
                    svc.create_or_update_from_artifact(
                        repo_id,
                        "race-pkg",
                        "1.0.0",
                        if tag == "a" { 100 + i } else { 200 + i },
                        &format!("{}{:0>63}", tag, i),
                        None,
                        None,
                    )
                    .await
                    .expect("upsert must not fail with 23502 (#3931)");
                }
            }));
        }
        for h in handles {
            h.await.expect("publisher task panicked");
        }

        let size: i64 = sqlx::query_scalar(
            "SELECT size_bytes FROM packages WHERE repository_id = $1 AND name = 'race-pkg'",
        )
        .bind(fx.repo_id)
        .fetch_one(&fx.pool)
        .await
        .expect("packages row exists");
        assert!(size > 0, "size_bytes must be a real size, got {size}");

        fx.teardown().await;
    }
}
