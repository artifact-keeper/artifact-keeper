//! npm dist-tags of deleted versions.

use sqlx::PgPool;

/// Drop every dist-tag of `package` that points at one of `versions` once no
/// live `artifacts` row of that version is left in the repository (#5604).
///
/// Shared by `npm unpublish` and every soft delete that goes through
/// `ArtifactService::finish_delete` (the REST artifact delete included), so a
/// tag can never outlive the version it names: a stale `latest` would
/// otherwise come back into force the moment that version is republished,
/// overriding the semver-derived `latest` of newer versions. `latest` is not
/// rewritten here; once its tag is gone the packument derives it again from
/// the versions that are left (`derive_latest_version`). A no-op for a
/// package without a dist-tags row (every non-npm artifact).
pub(crate) async fn drop_dist_tags_for_deleted_versions(
    db: &PgPool,
    repo_id: uuid::Uuid,
    package: &str,
    versions: &[String],
) -> sqlx::Result<()> {
    if versions.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE npm_dist_tags t SET tags = COALESCE( \
             (SELECT jsonb_object_agg(e.key, e.value) FROM jsonb_each(t.tags) e \
              WHERE NOT (e.value #>> '{}' = ANY($3) AND NOT EXISTS ( \
                  SELECT 1 FROM artifacts a \
                  WHERE a.repository_id = t.repository_id AND a.name = t.name \
                    AND a.version = e.value #>> '{}' AND a.is_deleted = false))), \
             '{}'::jsonb), updated_at = NOW() \
         WHERE t.repository_id = $1 AND t.name = $2 \
           AND EXISTS (SELECT 1 FROM jsonb_each(t.tags) e WHERE e.value #>> '{}' = ANY($3))",
    )
    .bind(repo_id)
    .bind(package)
    .bind(versions)
    .execute(db)
    .await?;
    Ok(())
}
