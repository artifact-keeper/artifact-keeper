//! Keeps a federated user's local group memberships in step with what the
//! identity provider reports.

use uuid::Uuid;

use crate::error::{AppError, Result};

/// Reconcile a federated user's group memberships against the `groups` table.
///
/// For each group name in `idp_groups`:
/// - Find the group by name **within this provider's namespace** — i.e. only
///   a group already tagged with `external_source = source` and
///   `external_provider_id = provider_id` is reused; if missing, auto-create
///   it with those tags.
/// - Ensure a `user_group_members` row exists.
///
/// A name collision with any group OUTSIDE that namespace — operator-managed
/// (`external_source IS NULL`) or owned by another source/provider — is
/// refused and logged instead of granting membership (issue #2759): matching
/// by name alone would let an IdP-supplied group name (e.g. an AD `cn` from a
/// low-privilege OU, #2468) attach a federated user to a same-named
/// privileged local group the operator created.
///
/// Then remove the user from any group that:
/// - is tagged with this same `external_source` + `external_provider_id`, AND
/// - is not present in `idp_groups`.
///
/// The prune is scoped to `(source, provider_id)`, so SAML-managed and
/// OIDC-managed memberships never strip each other, and operator-managed
/// groups (NULL `external_source`) are never modified by this sync.
/// (Issues #1094, #2333, #2759.)
/// Maximum length of `groups.name` (`VARCHAR(255)`, see
/// `018_groups_permissions.sql`). Postgres counts characters, not bytes, for
/// `varchar(n)`.
pub(crate) const MAX_GROUP_NAME_CHARS: usize = 255;

/// Why a provider-supplied group name cannot be synced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GroupNameRejection {
    /// Blank / whitespace-only claim entry — silently skipped, as before.
    Empty,
    /// Longer than `groups.name` can hold. Pre-#2835 this aborted the whole
    /// transaction with `value too long for type character varying(255)`, so a
    /// single oversized claim entry dropped **all** of the user's groups.
    TooLong { chars: usize },
}

/// Validate one IdP-supplied group name against what `groups.name` can store.
///
/// Returns `None` when the name is syncable. The name itself is returned to the
/// caller untouched (not trimmed) so an existing group created from the raw
/// claim value still matches on the `ON CONFLICT (name)` upsert.
pub(crate) fn federated_group_name_rejection(name: &str) -> Option<GroupNameRejection> {
    if name.trim().is_empty() {
        return Some(GroupNameRejection::Empty);
    }
    let chars = name.chars().count();
    if chars > MAX_GROUP_NAME_CHARS {
        return Some(GroupNameRejection::TooLong { chars });
    }
    None
}

/// Savepoint name wrapping one group's DB work so a single failure rolls back
/// only that group rather than aborting the whole sync transaction (#2835).
const GROUP_SYNC_SAVEPOINT: &str = "federated_group_sync";

/// Find or create a federated group inside one provider namespace.
///
/// Returns the group id, or `None` when the name is already owned by a local
/// group or by a different federated source/provider. The ownership guard is
/// shared by normal login synchronization and admin pre-provisioning.
pub(crate) async fn ensure_federated_group(
    conn: &mut sqlx::PgConnection,
    provider_id: Uuid,
    source: &str,
    name: &str,
) -> Result<Option<Uuid>> {
    // Find-or-create the group atomically, scoped to THIS provider's
    // namespace. Concurrent first-logins for the same brand-new group
    // name from different users would race a separate SELECT + INSERT,
    // with the loser of the race hitting the UNIQUE constraint on
    // `groups.name` and aborting the transaction. ON CONFLICT (name)
    // DO UPDATE … RETURNING id collapses the race into a single atomic
    // upsert; the no-op `DO UPDATE` assignment is what makes RETURNING
    // populate for the conflicting row.
    //
    // The DO UPDATE … WHERE clause is the #2759 ownership guard: the
    // conflicting row is "updated" (and therefore returned) ONLY when it
    // is already tagged with this same source + provider id. A collision
    // with an operator-managed group (NULL external_source — the
    // NULL = $3 comparison is never true) or with a group owned by a
    // different source/provider returns no row.
    let group_id: Option<(Uuid,)> = sqlx::query_as(
        r#"
            INSERT INTO groups (name, description, external_source, external_provider_id)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
            WHERE groups.external_source = EXCLUDED.external_source
              AND groups.external_provider_id = EXCLUDED.external_provider_id
            RETURNING id
            "#,
    )
    .bind(name)
    .bind(match source {
        "saml" => format!("Auto-created from SAML group attribute: {name}"),
        "ldap" => format!("Auto-created from LDAP group: {name}"),
        _ => format!("Auto-created from OIDC group claim: {name}"),
    })
    .bind(source)
    .bind(provider_id)
    .fetch_optional(&mut *conn)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(group_id.map(|(group_id,)| group_id))
}

/// Upsert one federated group and ensure the user's membership in it.
///
/// Returns the group id, or `None` when the name collides with a group outside
/// this provider's namespace (the #2759 ownership refusal).
async fn sync_one_federated_group(
    conn: &mut sqlx::PgConnection,
    user_id: Uuid,
    provider_id: Uuid,
    source: &str,
    name: &str,
) -> Result<Option<Uuid>> {
    let group_id = ensure_federated_group(&mut *conn, provider_id, source, name).await?;
    let Some(group_id) = group_id else {
        return Ok(None);
    };

    sqlx::query(
        r#"
            INSERT INTO user_group_members (user_id, group_id)
            VALUES ($1, $2)
            ON CONFLICT (user_id, group_id) DO NOTHING
            "#,
    )
    .bind(user_id)
    .bind(group_id)
    .execute(&mut *conn)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(Some(group_id))
}

pub(crate) async fn sync_federated_groups_to_local_groups(
    pool: &sqlx::PgPool,
    user_id: Uuid,
    provider_id: Uuid,
    source: &str,
    idp_groups: &[String],
) -> Result<()> {
    let mut tx = pool
        .begin()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    // Upsert each external group: find-or-create, then ensure membership.
    //
    // Each group's DB work runs inside its own SAVEPOINT (#2835). Before this,
    // one bad group name aborted the whole transaction, so a user whose IdP
    // emitted a single oversized name lost ALL of their group memberships —
    // including the legitimate ones from the id_token. Names that cannot fit
    // `groups.name` are now rejected up front (no statement is issued, so the
    // transaction is never poisoned), and any residual per-group failure is
    // logged and rolled back to the savepoint so the remaining groups still
    // sync.
    let mut current_group_ids: Vec<Uuid> = Vec::with_capacity(idp_groups.len());
    for name in idp_groups {
        match federated_group_name_rejection(name) {
            None => {}
            Some(GroupNameRejection::Empty) => continue,
            Some(GroupNameRejection::TooLong { chars }) => {
                tracing::warn!(
                    source = %source,
                    provider_id = %provider_id,
                    user_id = %user_id,
                    name_chars = chars,
                    max_chars = MAX_GROUP_NAME_CHARS,
                    "Skipping federated group: name exceeds groups.name capacity; \
                     the user's remaining groups still sync (#2835)"
                );
                continue;
            }
        }

        sqlx::query(sqlx::AssertSqlSafe(&*format!(
            "SAVEPOINT {GROUP_SYNC_SAVEPOINT}"
        )))
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        match sync_one_federated_group(&mut tx, user_id, provider_id, source, name).await {
            // (savepoint bookkeeping below keeps one bad group from poisoning
            // the transaction the rest of the sync runs in)
            Ok(Some(group_id)) => {
                sqlx::query(sqlx::AssertSqlSafe(&*format!(
                    "RELEASE SAVEPOINT {GROUP_SYNC_SAVEPOINT}"
                )))
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
                current_group_ids.push(group_id);
            }
            Ok(None) => {
                sqlx::query(sqlx::AssertSqlSafe(&*format!(
                    "RELEASE SAVEPOINT {GROUP_SYNC_SAVEPOINT}"
                )))
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
                tracing::warn!(
                    group = %name,
                    source = %source,
                    provider_id = %provider_id,
                    user_id = %user_id,
                    "Refusing to add federated user to name-colliding group not \
                     managed by this provider (operator-managed or foreign-source \
                     group of the same name exists); membership not granted (#2759)"
                );
            }
            Err(e) => {
                sqlx::query(sqlx::AssertSqlSafe(&*format!(
                    "ROLLBACK TO SAVEPOINT {GROUP_SYNC_SAVEPOINT}"
                )))
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
                tracing::warn!(
                    group = %name,
                    source = %source,
                    provider_id = %provider_id,
                    user_id = %user_id,
                    error = %e,
                    "Federated group sync failed for one group; continuing with \
                     the rest (#2835)"
                );
            }
        }
    }

    // Remove the user from any group managed by this same source (and same
    // provider) that they are no longer a member of according to the latest
    // values. We deliberately limit the scope to groups marked
    // external_source = source AND external_provider_id = provider_id so we
    // never strip membership in operator-managed groups, groups owned by
    // other IdPs, or groups managed by the other protocol (SAML vs OIDC).
    sqlx::query(
        r#"
        DELETE FROM user_group_members
        WHERE user_id = $1
          AND group_id IN (
              SELECT id FROM groups
              WHERE external_source = $4
                AND external_provider_id = $2
                AND NOT (id = ANY($3))
          )
        "#,
    )
    .bind(user_id)
    .bind(provider_id)
    .bind(&current_group_ids)
    .bind(source)
    .execute(&mut *tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    tx.commit()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(())
}
