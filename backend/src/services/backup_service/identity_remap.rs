//! Map archived user, role and group ids onto the rows this server already
//! has (#5856).
//!
//! Every install creates its own bootstrap admin and seeds its own roles, each
//! with a random id. A restore into a fresh server therefore meets an archived
//! `admin` whose username already exists under another id, and archived roles
//! whose names do. Those identity rows conflict and are skipped
//! (`ON CONFLICT DO NOTHING`), and every row that refers to them by the
//! archived id (a repository's `created_by`, an artifact's `uploaded_by`, a
//! `user_roles` row, ...) would then fail its foreign key. The remap is built
//! before any row is inserted and applied to every row that references one of
//! these tables, so those rows point at the server's own identity rows.
//!
//! A name match does not prove the live row is the archived one: the
//! archived user or group may have been deleted and the name given to
//! someone else since (GHSA-mchp-g5mw-mfrx). So the rows that grant a
//! remapped user or group access (API tokens, roles, group memberships,
//! permissions) are held back unless the operator asks for them
//! ([`IdentityRemap::hold_back`]). Attribution (who created or uploaded a
//! row) is still remapped. An archived id that still exists here, under a
//! new name, is not remapped at all: it is the same row, and the archive's
//! references restore onto it by id.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use sqlx::PgConnection;
use uuid::Uuid;

use crate::error::{AppError, Result};

/// The identity tables a restore matches by natural key, with that key. Every
/// key here carries a unique constraint, so a live match is the row the
/// archived one conflicts with.
const IDENTITY_KEYS: &[(&str, &str)] =
    &[("users", "username"), ("roles", "name"), ("groups", "name")];

/// `permissions` names its principal by type and id, with no foreign key.
const POLYMORPHIC_PRINCIPALS: &[(&str, &str, &str)] =
    &[("permissions", "principal_type", "principal_id")];

/// The rows that grant the user they name access, by (table, user column).
/// `user_group_members` (a user and a group), `permissions` (a user or a
/// group principal) and `api_token_repositories` (following its token) are
/// handled in [`IdentityRemap::hold_back`] itself.
const USER_ACCESS: &[(&str, &str)] = &[
    ("api_tokens", "user_id"),
    ("user_roles", "user_id"),
    ("role_assignments", "user_id"),
];

/// An archived user whose username belongs to another live account.
#[derive(Debug, Clone)]
struct RemappedUser {
    username: String,
    /// The archived and the live email are equal, ignoring case.
    same_email: bool,
}

/// Archived identity ids that exist on this server under another id, and the
/// columns that refer to them.
#[derive(Debug, Default)]
pub(super) struct IdentityRemap {
    /// Referenced table to (archived id, live id).
    ids: HashMap<&'static str, HashMap<Uuid, Uuid>>,
    /// Referencing table to its (column, referenced table) foreign keys.
    columns: HashMap<String, Vec<(String, &'static str)>>,
    /// The archived users of `ids["users"]`, by archived id.
    users: HashMap<Uuid, RemappedUser>,
    /// The archived names of the groups of `ids["groups"]`, by archived id.
    groups: HashMap<Uuid, String>,
}

/// The rows one restore held back (GHSA-mchp-g5mw-mfrx).
#[derive(Debug)]
pub(super) struct HeldBack {
    /// Carry access rows to a namesake (`rebind_identities_by_name`).
    rebind: bool,
    /// Held-back API tokens, to their username, so the token's repository
    /// rows are held back with it.
    tokens: HashMap<Uuid, String>,
    /// Table to (rows, usernames, group names).
    tables: BTreeMap<String, HeldRows>,
}

#[derive(Debug, Default)]
struct HeldRows {
    rows: usize,
    usernames: BTreeSet<String>,
    groups: BTreeSet<String>,
}

impl HeldBack {
    pub(super) fn new(rebind: bool) -> Self {
        Self {
            rebind,
            tokens: HashMap::new(),
            tables: BTreeMap::new(),
        }
    }

    fn record(&mut self, table: &str, username: Option<&str>, group: Option<&str>) {
        let held = self.tables.entry(table.to_string()).or_default();
        held.rows += 1;
        held.usernames.extend(username.map(str::to_string));
        held.groups.extend(group.map(str::to_string));
    }

    /// Clear the `parent_token_id` of a token another user minted with a
    /// held-back one (an admin's token that created a service account's).
    /// The parent row is not here, so the link would fail its foreign key;
    /// deleting a parent clears it too (`ON DELETE SET NULL`).
    pub(super) fn unlink_parent(&self, table: &str, row: &mut serde_json::Value) {
        if table == "api_tokens"
            && uuid_of(row, "parent_token_id").is_some_and(|id| self.tokens.contains_key(&id))
        {
            row["parent_token_id"] = serde_json::Value::Null;
        }
    }

    pub(super) fn into_skipped(self) -> Vec<super::SkippedIdentityRows> {
        self.tables
            .into_iter()
            .map(|(table, held)| super::SkippedIdentityRows {
                table,
                rows: held.rows,
                usernames: held.usernames.into_iter().collect(),
                groups: held.groups.into_iter().collect(),
            })
            .collect()
    }
}

impl IdentityRemap {
    /// Build the remap from the archive's identity rows and the live ones.
    ///
    /// `rows_of` returns the archived rows of a table, or `None` when the
    /// archive does not carry it.
    pub(super) async fn build(
        conn: &mut PgConnection,
        rows_of: impl Fn(&str) -> Result<Option<Vec<serde_json::Value>>>,
    ) -> Result<Self> {
        let mut remap = Self::default();
        for &(table, key) in IDENTITY_KEYS {
            let Some(rows) = rows_of(table)? else {
                continue;
            };
            let archived = archived_keys(&rows, key);
            if archived.is_empty() {
                continue;
            }
            let names: Vec<String> = archived.keys().cloned().collect();
            // `table` and `key` come from IDENTITY_KEYS, never from the archive.
            let query = format!("SELECT id, {key}::text FROM {table} WHERE {key} = ANY($1)");
            let live: Vec<(Uuid, String)> = sqlx::query_as(sqlx::AssertSqlSafe(&*query))
                .bind(&names)
                .fetch_all(&mut *conn)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
            let mut ids = remap_ids(&archived, live);
            if !ids.is_empty() {
                // An archived id that still exists here belongs to the same
                // row under a new name: its references restore onto it by
                // id, not onto whoever holds the old name now.
                let archived_ids: Vec<Uuid> = ids.keys().copied().collect();
                let query = format!("SELECT id FROM {table} WHERE id = ANY($1)");
                let still_here: Vec<Uuid> = sqlx::query_scalar(sqlx::AssertSqlSafe(&*query))
                    .bind(&archived_ids)
                    .fetch_all(&mut *conn)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
                for id in still_here {
                    ids.remove(&id);
                }
            }
            if table == "users" && !ids.is_empty() {
                remap.users = remapped_users(&mut *conn, &rows, &ids).await?;
            }
            if table == "groups" {
                remap.groups = archived
                    .iter()
                    .filter(|(_, id)| ids.contains_key(id))
                    .map(|(name, id)| (*id, name.clone()))
                    .collect();
            }
            if !ids.is_empty() {
                tracing::info!(
                    table,
                    remapped = ids.len(),
                    "restore maps archived ids onto existing rows by {key}"
                );
                remap.ids.insert(table, ids);
            }
        }
        if remap.ids.is_empty() {
            return Ok(remap);
        }

        let referenced: Vec<&str> = remap.ids.keys().copied().collect();
        // Single-column foreign keys only; every user, role and group
        // reference in the schema is one.
        let fks: Vec<(String, String, String)> = sqlx::query_as(
            "SELECT cl.relname::text, att.attname::text, ref.relname::text \
             FROM pg_constraint c \
             JOIN pg_class cl ON cl.oid = c.conrelid \
             JOIN pg_class ref ON ref.oid = c.confrelid \
             JOIN pg_namespace n ON n.oid = cl.relnamespace \
             JOIN pg_attribute att ON att.attrelid = c.conrelid AND att.attnum = c.conkey[1] \
             WHERE c.contype = 'f' AND array_length(c.conkey, 1) = 1 \
               AND n.nspname = current_schema() AND ref.relname = ANY($1)",
        )
        .bind(&referenced)
        .fetch_all(&mut *conn)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
        for (table, column, target) in fks {
            let Some(&target) = referenced.iter().find(|t| **t == target) else {
                continue;
            };
            remap
                .columns
                .entry(table)
                .or_default()
                .push((column, target));
        }
        Ok(remap)
    }

    /// Whether the archived `table` row grants access to a user or group
    /// that exists here only as another row with the same name, and is
    /// therefore left out (and recorded in `held`). Decided on the archived
    /// ids, so it runs before [`Self::apply`].
    ///
    /// With `rebind_identities_by_name` the row carries over, except an API
    /// token whose archived owner's email differs from the live account's:
    /// a token is a credential, and a username alone is too weak a match to
    /// hand one over.
    pub(super) fn hold_back(
        &self,
        held: &mut HeldBack,
        table: &str,
        row: &serde_json::Value,
    ) -> bool {
        if table == "api_token_repositories" {
            let Some(username) = uuid_of(row, "token_id").and_then(|t| held.tokens.get(&t)) else {
                return false;
            };
            let username = username.clone();
            held.record(table, Some(&username), None);
            return true;
        }
        let (user, group) = principals(table, row);
        let user = user.and_then(|id| self.users.get(&id));
        let group = group.and_then(|id| self.groups.get(&id));
        if user.is_none() && group.is_none() {
            return false;
        }
        if held.rebind && (table != "api_tokens" || user.is_some_and(|u| u.same_email)) {
            return false;
        }
        if let (Some(token), Some(user)) = (
            (table == "api_tokens")
                .then(|| uuid_of(row, "id"))
                .flatten(),
            user,
        ) {
            held.tokens.insert(token, user.username.clone());
        }
        held.record(
            table,
            user.map(|u| u.username.as_str()),
            group.map(String::as_str),
        );
        true
    }

    /// Rewrite the identity references of one archived `table` row.
    pub(super) fn apply(&self, table: &str, row: &mut serde_json::Value) {
        let Some(fields) = row.as_object_mut() else {
            return;
        };
        for (column, target) in self.columns.get(table).into_iter().flatten() {
            self.rewrite(fields, column, target);
        }
        for &(_, type_column, id_column) in POLYMORPHIC_PRINCIPALS
            .iter()
            .filter(|(polymorphic, _, _)| *polymorphic == table)
        {
            let target = match fields.get(type_column).and_then(|t| t.as_str()) {
                Some("user") => "users",
                Some("group") => "groups",
                _ => continue,
            };
            self.rewrite(fields, id_column, target);
        }
    }

    fn rewrite(
        &self,
        fields: &mut serde_json::Map<String, serde_json::Value>,
        column: &str,
        target: &str,
    ) {
        let Some(serde_json::Value::String(value)) = fields.get_mut(column) else {
            return;
        };
        let live = Uuid::parse_str(value)
            .ok()
            .and_then(|archived| self.ids.get(target)?.get(&archived));
        if let Some(live) = live {
            *value = live.to_string();
        }
    }

    #[cfg(test)]
    pub(super) fn from_parts(
        ids: HashMap<&'static str, HashMap<Uuid, Uuid>>,
        columns: HashMap<String, Vec<(String, &'static str)>>,
    ) -> Self {
        Self {
            ids,
            columns,
            users: HashMap::new(),
            groups: HashMap::new(),
        }
    }

    #[cfg(test)]
    fn with_user(mut self, archived: Uuid, username: &str, same_email: bool) -> Self {
        self.users.insert(
            archived,
            RemappedUser {
                username: username.to_string(),
                same_email,
            },
        );
        self
    }

    #[cfg(test)]
    fn with_group(mut self, archived: Uuid, name: &str) -> Self {
        self.groups.insert(archived, name.to_string());
        self
    }
}

/// The archived user and group an access row of `table` grants to.
fn principals(table: &str, row: &serde_json::Value) -> (Option<Uuid>, Option<Uuid>) {
    match table {
        "permissions" => match row.get("principal_type").and_then(|t| t.as_str()) {
            Some("user") => (uuid_of(row, "principal_id"), None),
            Some("group") => (None, uuid_of(row, "principal_id")),
            _ => (None, None),
        },
        "user_group_members" => (uuid_of(row, "user_id"), uuid_of(row, "group_id")),
        _ => match USER_ACCESS.iter().find(|(t, _)| *t == table) {
            Some(&(_, column)) => (uuid_of(row, column), None),
            None => (None, None),
        },
    }
}

fn uuid_of(row: &serde_json::Value, column: &str) -> Option<Uuid> {
    Uuid::parse_str(row.get(column)?.as_str()?).ok()
}

/// The archived users of `ids` (archived id to live id), with whether each
/// one's email equals the live namesake's, ignoring case.
async fn remapped_users(
    conn: &mut PgConnection,
    rows: &[serde_json::Value],
    ids: &HashMap<Uuid, Uuid>,
) -> Result<HashMap<Uuid, RemappedUser>> {
    let live_ids: Vec<Uuid> = ids.values().copied().collect();
    let live: HashMap<Uuid, String> =
        sqlx::query_as::<_, (Uuid, String)>("SELECT id, email::text FROM users WHERE id = ANY($1)")
            .bind(&live_ids)
            .fetch_all(&mut *conn)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .into_iter()
            .collect();
    Ok(rows
        .iter()
        .filter_map(|row| {
            let archived = uuid_of(row, "id")?;
            let live_email = live.get(ids.get(&archived)?);
            let email = row.get("email").and_then(|e| e.as_str());
            Some((
                archived,
                RemappedUser {
                    username: row.get("username")?.as_str()?.to_string(),
                    same_email: same_email(email, live_email.map(String::as_str)),
                },
            ))
        })
        .collect())
}

/// Two emails name the same mailbox for this purpose: both present and equal
/// ignoring case and surrounding whitespace.
fn same_email(archived: Option<&str>, live: Option<&str>) -> bool {
    match (archived.map(str::trim), live.map(str::trim)) {
        (Some(a), Some(l)) if !a.is_empty() => a.to_lowercase() == l.to_lowercase(),
        _ => false,
    }
}

/// Natural key to archived id, for the rows that carry both.
fn archived_keys(rows: &[serde_json::Value], key: &str) -> HashMap<String, Uuid> {
    rows.iter()
        .filter_map(|row| {
            let id = Uuid::parse_str(row.get("id")?.as_str()?).ok()?;
            Some((row.get(key)?.as_str()?.to_string(), id))
        })
        .collect()
}

/// Archived id to live id, for every natural key that exists under another id.
fn remap_ids(archived: &HashMap<String, Uuid>, live: Vec<(Uuid, String)>) -> HashMap<Uuid, Uuid> {
    live.into_iter()
        .filter_map(|(live_id, name)| {
            let archived_id = *archived.get(&name)?;
            (archived_id != live_id).then_some((archived_id, live_id))
        })
        .collect()
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn only_keys_that_exist_under_another_id_are_remapped_5856() {
        let (same, moved, absent) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let live_moved = Uuid::new_v4();
        let rows = vec![
            json!({"id": same.to_string(), "username": "kept"}),
            json!({"id": moved.to_string(), "username": "admin"}),
            json!({"id": absent.to_string(), "username": "new"}),
            json!({"id": "not-a-uuid", "username": "broken"}),
            json!({"username": "no-id"}),
        ];
        let archived = archived_keys(&rows, "username");
        assert_eq!(archived.len(), 3);
        let ids = remap_ids(
            &archived,
            vec![(same, "kept".into()), (live_moved, "admin".into())],
        );
        assert_eq!(ids, HashMap::from([(moved, live_moved)]));
    }

    #[test]
    fn apply_rewrites_only_mapped_references_of_known_columns_5856() {
        let (old_admin, new_admin) = (Uuid::new_v4(), Uuid::new_v4());
        let (old_role, new_role) = (Uuid::new_v4(), Uuid::new_v4());
        let other = Uuid::new_v4();
        let remap = IdentityRemap::from_parts(
            HashMap::from([
                ("users", HashMap::from([(old_admin, new_admin)])),
                ("roles", HashMap::from([(old_role, new_role)])),
            ]),
            HashMap::from([(
                "user_roles".to_string(),
                vec![
                    ("user_id".to_string(), "users"),
                    ("role_id".to_string(), "roles"),
                ],
            )]),
        );
        let mut row = json!({"user_id": old_admin.to_string(), "role_id": old_role.to_string()});
        remap.apply("user_roles", &mut row);
        assert_eq!(
            row,
            json!({"user_id": new_admin.to_string(), "role_id": new_role.to_string()})
        );

        let mut unmapped = json!({"user_id": other.to_string(), "role_id": null});
        remap.apply("user_roles", &mut unmapped);
        assert_eq!(
            unmapped,
            json!({"user_id": other.to_string(), "role_id": null})
        );

        // A table with no foreign key to an identity table is left alone,
        // even when one of its values happens to equal a remapped id.
        let mut unrelated = json!({"user_id": old_admin.to_string()});
        remap.apply("system_settings", &mut unrelated);
        assert_eq!(unrelated, json!({"user_id": old_admin.to_string()}));
    }

    #[test]
    fn apply_rewrites_a_permission_by_its_principal_type_5856() {
        let (old_admin, new_admin) = (Uuid::new_v4(), Uuid::new_v4());
        let (old_group, new_group) = (Uuid::new_v4(), Uuid::new_v4());
        let remap = IdentityRemap::from_parts(
            HashMap::from([
                ("users", HashMap::from([(old_admin, new_admin)])),
                ("groups", HashMap::from([(old_group, new_group)])),
            ]),
            HashMap::new(),
        );
        for (kind, old, new) in [
            ("user", old_admin, new_admin),
            ("group", old_group, new_group),
        ] {
            let mut row = json!({"principal_type": kind, "principal_id": old.to_string()});
            remap.apply("permissions", &mut row);
            assert_eq!(row["principal_id"], json!(new.to_string()), "{kind}");
        }
        // The id of the other kind is not touched.
        let mut row = json!({"principal_type": "group", "principal_id": old_admin.to_string()});
        remap.apply("permissions", &mut row);
        assert_eq!(row["principal_id"], json!(old_admin.to_string()));
    }

    /// GHSA-mchp-g5mw-mfrx: the access rows of a user known here only by a
    /// namesake are held back, attribution and other users' rows are not,
    /// and a token's repository rows follow the token.
    #[test]
    fn access_rows_of_a_remapped_user_are_held_back_by_default() {
        let (old_alice, new_alice, other) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let token = Uuid::new_v4();
        let remap = IdentityRemap::from_parts(
            HashMap::from([("users", HashMap::from([(old_alice, new_alice)]))]),
            HashMap::new(),
        )
        .with_user(old_alice, "alice", true);
        let mut held = HeldBack::new(false);
        let alice = old_alice.to_string();
        for (table, row) in [
            (
                "api_tokens",
                json!({"id": token.to_string(), "user_id": alice}),
            ),
            (
                "api_token_repositories",
                json!({"token_id": token.to_string()}),
            ),
            ("user_roles", json!({"user_id": alice})),
            ("role_assignments", json!({"user_id": alice})),
            ("user_group_members", json!({"user_id": alice})),
            (
                "permissions",
                json!({"principal_type": "user", "principal_id": alice}),
            ),
        ] {
            assert!(remap.hold_back(&mut held, table, &row), "{table}");
        }
        for (table, row) in [
            (
                "api_tokens",
                json!({"id": Uuid::new_v4().to_string(), "user_id": other.to_string()}),
            ),
            (
                "api_token_repositories",
                json!({"token_id": Uuid::new_v4().to_string()}),
            ),
            (
                "permissions",
                json!({"principal_type": "group", "principal_id": alice}),
            ),
            ("repositories", json!({"created_by": alice})),
            ("artifacts", json!({"uploaded_by": alice})),
        ] {
            assert!(!remap.hold_back(&mut held, table, &row), "{table}");
        }
        let skipped = held.into_skipped();
        assert_eq!(skipped.len(), 6, "{skipped:?}");
        assert!(skipped
            .iter()
            .all(|s| s.rows == 1 && s.usernames == ["alice".to_string()]));
    }

    /// With the option on, roles and memberships carry on the username; an
    /// API token carries only when the email matches too.
    #[test]
    fn rebinding_carries_a_token_only_when_the_email_matches() {
        let (matched, mismatched) = (Uuid::new_v4(), Uuid::new_v4());
        let remap = IdentityRemap::from_parts(
            HashMap::from([(
                "users",
                HashMap::from([(matched, Uuid::new_v4()), (mismatched, Uuid::new_v4())]),
            )]),
            HashMap::new(),
        )
        .with_user(matched, "alice", true)
        .with_user(mismatched, "bob", false);
        let mut held = HeldBack::new(true);
        let token = Uuid::new_v4();
        let bob = mismatched.to_string();
        assert!(!remap.hold_back(
            &mut held,
            "api_tokens",
            &json!({"id": Uuid::new_v4().to_string(), "user_id": matched.to_string()})
        ));
        assert!(remap.hold_back(
            &mut held,
            "api_tokens",
            &json!({"id": token.to_string(), "user_id": bob})
        ));
        assert!(remap.hold_back(
            &mut held,
            "api_token_repositories",
            &json!({"token_id": token.to_string()})
        ));
        assert!(!remap.hold_back(&mut held, "user_roles", &json!({"user_id": bob})));
        let skipped = held.into_skipped();
        assert_eq!(
            skipped
                .iter()
                .map(|s| (s.table.as_str(), s.rows))
                .collect::<Vec<_>>(),
            [("api_token_repositories", 1), ("api_tokens", 1)]
        );
    }

    /// A token another user minted with a held-back token stays, without the
    /// link to a row that is not restored. Any other link is kept.
    #[test]
    fn a_token_minted_with_a_held_back_one_loses_only_that_link() {
        let (admin, parent, kept) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let remap = IdentityRemap::from_parts(
            HashMap::from([("users", HashMap::from([(admin, Uuid::new_v4())]))]),
            HashMap::new(),
        )
        .with_user(admin, "admin", false);
        let mut held = HeldBack::new(false);
        assert!(remap.hold_back(
            &mut held,
            "api_tokens",
            &json!({"id": parent.to_string(), "user_id": admin.to_string()})
        ));
        for (link, want) in [(parent, json!(null)), (kept, json!(kept.to_string()))] {
            let mut row = json!({
                "id": Uuid::new_v4().to_string(),
                "user_id": Uuid::new_v4().to_string(),
                "parent_token_id": link.to_string(),
            });
            assert!(!remap.hold_back(&mut held, "api_tokens", &row));
            held.unlink_parent("api_tokens", &mut row);
            assert_eq!(row["parent_token_id"], want);
        }
    }

    #[test]
    fn emails_match_ignoring_case_and_never_when_missing() {
        assert!(same_email(
            Some("Alice@Example.test"),
            Some("alice@example.test ")
        ));
        assert!(!same_email(
            Some("alice@example.test"),
            Some("alice@other.test")
        ));
        assert!(!same_email(None, Some("alice@example.test")));
        assert!(!same_email(Some(""), Some("")));
        assert!(!same_email(Some("alice@example.test"), None));
    }

    /// A remapped group's memberships and permissions are held back like a
    /// remapped user's, and carried with the option.
    #[test]
    fn access_rows_of_a_remapped_group_are_held_back_by_default() {
        let (old_group, new_group, bob) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        let remap = IdentityRemap::from_parts(
            HashMap::from([("groups", HashMap::from([(old_group, new_group)]))]),
            HashMap::new(),
        )
        .with_group(old_group, "release");
        let group = old_group.to_string();
        let rows = [
            (
                "user_group_members",
                json!({"user_id": bob.to_string(), "group_id": group}),
            ),
            (
                "permissions",
                json!({"principal_type": "group", "principal_id": group}),
            ),
        ];
        let mut held = HeldBack::new(false);
        for (table, row) in &rows {
            assert!(remap.hold_back(&mut held, table, row), "{table}");
        }
        // A user principal with the group's id is not the group.
        assert!(!remap.hold_back(
            &mut held,
            "permissions",
            &json!({"principal_type": "user", "principal_id": group})
        ));
        let skipped = held.into_skipped();
        assert_eq!(skipped.len(), 2, "{skipped:?}");
        assert!(skipped
            .iter()
            .all(|s| s.groups == ["release".to_string()] && s.usernames.is_empty()));

        let mut rebinding = HeldBack::new(true);
        for (table, row) in &rows {
            assert!(!remap.hold_back(&mut rebinding, table, row), "{table}");
        }
        assert!(rebinding.into_skipped().is_empty());
    }
}
