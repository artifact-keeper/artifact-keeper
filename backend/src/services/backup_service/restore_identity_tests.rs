//! A restore into a server that already has its own admin and roles (#5856).

use super::*;
use crate::api::handlers::test_db_helpers as tdh;
use crate::services::storage_service::FilesystemBackend;

fn rebinding() -> RestoreOptions {
    RestoreOptions {
        rebind_identities_by_name: true,
        ..options()
    }
}

fn options() -> RestoreOptions {
    RestoreOptions {
        restore_database: true,
        restore_artifacts: true,
        target_repository_id: None,
        allow_unverified_archive: false,
        actor: None,
        rebind_identities_by_name: false,
    }
}

/// Store a completed full backup of `tables` and `contents`, with its payload
/// checksum recorded on the row the way a real backup records it.
pub(super) async fn archive_tables(
    service: &BackupService,
    tables: &[(&str, serde_json::Value)],
    contents: &[(String, Vec<u8>)],
) -> Uuid {
    let job = service
        .create(CreateBackupRequest {
            backup_type: BackupType::Full,
            repository_ids: None,
            exclude_repository_ids: None,
            since: None,
            created_by: None,
            name: None,
        })
        .await
        .unwrap();
    let dumps: Vec<(&str, Vec<u8>)> = tables
        .iter()
        .map(|(table, rows)| (*table, serde_json::to_vec(rows).unwrap()))
        .collect();
    let tables: Vec<(&str, &[u8])> = dumps
        .iter()
        .map(|(table, bytes)| (*table, bytes.as_slice()))
        .collect();
    let contents: Vec<_> = contents
        .iter()
        .map(|(key, bytes)| (key.as_str(), bytes.as_slice()))
        .collect();
    let (size, checksum) = payload_summary(tables.iter().copied().chain(contents.iter().copied()));
    let manifest = BackupManifest {
        version: "1.0".into(),
        backup_id: job.id,
        backup_type: BackupType::Full,
        created_at: Utc::now(),
        database_tables: tables.iter().map(|(t, _)| t.to_string()).collect(),
        artifact_count: contents.len() as i64,
        artifacts_unreadable: 0,
        total_size_bytes: size,
        checksum: checksum.clone(),
        contents: BackupContents::default(),
    };
    let tar =
        build_backup_tar(&tables, &contents, &serde_json::to_vec(&manifest).unwrap()).unwrap();
    let length = tar.len() as i64;
    service
        .archive_storage
        .put(job.storage_path.as_ref().unwrap(), Bytes::from(tar))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE backups SET status='completed',size_bytes=$2,payload_checksum=$3 WHERE id=$1",
    )
    .bind(job.id)
    .bind(length)
    .bind(checksum)
    .execute(&service.db)
    .await
    .unwrap();
    job.id
}

/// Rows of `table` matching `filter` (bound to `id`), as a backup dumps them.
async fn dump(pool: &PgPool, table: &str, filter: &str, id: Uuid) -> Vec<serde_json::Value> {
    let query = format!("SELECT row_to_json(t) FROM {table} t WHERE {filter}");
    sqlx::query_scalar(sqlx::AssertSqlSafe(&*query))
        .bind(id)
        .fetch_all(pool)
        .await
        .unwrap()
}

fn service_on(f: &tdh::Fixture) -> BackupService {
    let storage = Arc::new(StorageService::new(Arc::new(FilesystemBackend::new(
        f.storage_dir.clone(),
    ))));
    BackupService::new(f.pool.clone(), storage)
}

/// The source server's admin owns a repository, an artifact, a webhook, a
/// global role, a repository role and a permission. The target is a fresh
/// server: its own admin holds the same username under another id, and it
/// seeded the same role names with ids of its own. Everything the admin owns
/// comes back, owned by the target's rows. The admin's roles and permission
/// are access, and a username alone does not make the target's admin the
/// same person (GHSA-mchp-g5mw-mfrx): they are left out and reported.
#[tokio::test]
async fn restore_into_a_fresh_server_keeps_rows_owned_by_archived_users_and_roles_5856() {
    restore_into_a_fresh_server(false).await;
}

/// The same restore with `rebind_identities_by_name`: the roles and the
/// permission go to the target's admin as well.
#[tokio::test]
async fn restore_into_a_fresh_server_rebinding_by_name_carries_roles_and_permissions() {
    restore_into_a_fresh_server(true).await;
}

async fn restore_into_a_fresh_server(rebind: bool) {
    let Some(f) = tdh::Fixture::setup("local", "generic").await else {
        return;
    };
    let pool = &f.pool;
    let service = service_on(&f);
    let source_admin = f.user_id;

    let key = format!("restore-5856/{}", Uuid::new_v4());
    let bytes = b"artifact owned by the archived admin".to_vec();
    service
        .storage
        .put(&key, Bytes::from(bytes.clone()))
        .await
        .unwrap();
    let artifact_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO artifacts (id, repository_id, path, name, size_bytes, checksum_sha256, \
         content_type, storage_key, uploaded_by) \
         VALUES ($1, $2, 'owned/a.bin', 'a.bin', $3, $4, 'application/octet-stream', $5, $6)",
    )
    .bind(artifact_id)
    .bind(f.repo_id)
    .bind(bytes.len() as i64)
    .bind(crate::services::artifact_service::ArtifactService::calculate_sha256(&bytes))
    .bind(&key)
    .bind(source_admin)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("UPDATE repositories SET created_by = $1 WHERE id = $2")
        .bind(source_admin)
        .bind(f.repo_id)
        .execute(pool)
        .await
        .unwrap();
    let webhook_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO webhooks (id, name, url, events, repository_id, created_by) \
         VALUES ($1, $2, 'https://hooks.example.test/5856', ARRAY['artifact_uploaded'], $3, $4)",
    )
    .bind(webhook_id)
    .bind(format!("hook-5856-{webhook_id}"))
    .bind(f.repo_id)
    .bind(source_admin)
    .execute(pool)
    .await
    .unwrap();
    let developer: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'developer'")
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
        .bind(source_admin)
        .bind(developer)
        .execute(pool)
        .await
        .unwrap();

    // A fine-grained grant names its principal by type and id, with no
    // foreign key to follow.
    let permission_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO permissions (id, principal_type, principal_id, target_type, target_id, actions) \
         VALUES ($1, 'user', $2, 'repository', $3, ARRAY['read'])",
    )
    .bind(permission_id)
    .bind(source_admin)
    .bind(f.repo_id)
    .execute(pool)
    .await
    .unwrap();
    let permissions = dump(pool, "permissions", "id = $1", permission_id).await;
    sqlx::query("DELETE FROM permissions WHERE id = $1")
        .bind(permission_id)
        .execute(pool)
        .await
        .unwrap();

    // The source install generated its own role ids: give every role the
    // archive mentions an id this server has never seen.
    let mut role_assignments = dump(pool, "role_assignments", "user_id = $1", source_admin).await;
    let mut user_roles = dump(pool, "user_roles", "user_id = $1", source_admin).await;
    assert!(!role_assignments.is_empty(), "fixture grants a repo role");
    let archived_repo_roles = role_assignments.len() as i64;
    let mut archived_roles: std::collections::HashMap<String, Uuid> = Default::default();
    let mut roles = Vec::new();
    for row in role_assignments.iter_mut().chain(user_roles.iter_mut()) {
        let live = row["role_id"].as_str().unwrap().to_string();
        if !archived_roles.contains_key(&live) {
            let mut role = dump(pool, "roles", "id = $1", live.parse().unwrap()).await;
            let archived = Uuid::new_v4();
            role[0]["id"] = serde_json::json!(archived);
            roles.append(&mut role);
            archived_roles.insert(live.clone(), archived);
        }
        row["role_id"] = serde_json::json!(archived_roles[&live]);
    }
    let mut conn = pool.acquire().await.unwrap();
    let repositories: Vec<serde_json::Value> =
        BackupService::export_table(&mut conn, "repositories")
            .await
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["id"] == f.repo_id.to_string())
            .cloned()
            .collect();
    let artifacts = BackupService::export_artifacts(&mut conn, Some(&[f.repo_id]), None)
        .await
        .unwrap();
    drop(conn);
    let tables = [
        (
            "users",
            dump(pool, "users", "id = $1", source_admin).await.into(),
        ),
        ("roles", roles.into()),
        ("user_roles", user_roles.into()),
        ("repositories", repositories.into()),
        ("artifacts", artifacts),
        ("role_assignments", role_assignments.into()),
        ("permissions", permissions.into()),
        (
            "webhooks",
            dump(pool, "webhooks", "id = $1", webhook_id).await.into(),
        ),
    ];
    let backup = archive_tables(&service, &tables, &[(key.clone(), bytes.clone())]).await;

    // The fresh server: none of the source's rows or bytes, and an admin of
    // its own that holds the archived admin's username.
    for sql in [
        "DELETE FROM webhooks WHERE id = $1",
        "DELETE FROM artifacts WHERE repository_id = $1",
        "DELETE FROM role_assignments WHERE repository_id = $1",
        "DELETE FROM repositories WHERE id = $1",
    ] {
        let id = if sql.contains("webhooks") {
            webhook_id
        } else {
            f.repo_id
        };
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(source_admin)
        .execute(pool)
        .await
        .unwrap();
    let target_admin = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin) \
         VALUES ($1, $2, $3, 'unused', 'local', true)",
    )
    .bind(target_admin)
    .bind(&f.username)
    .bind(format!("fresh-{target_admin}@test.local"))
    .execute(pool)
    .await
    .unwrap();
    service.storage.delete(&key).await.unwrap();

    let username = f.username.clone();
    let restored = service
        .restore(backup, if rebind { rebinding() } else { options() })
        .await
        .unwrap();

    let repo_owner: Option<Uuid> =
        sqlx::query_scalar("SELECT created_by FROM repositories WHERE id = $1")
            .bind(f.repo_id)
            .fetch_optional(pool)
            .await
            .unwrap()
            .flatten();
    let uploader: Option<Uuid> =
        sqlx::query_scalar("SELECT uploaded_by FROM artifacts WHERE id = $1")
            .bind(artifact_id)
            .fetch_optional(pool)
            .await
            .unwrap()
            .flatten();
    let hook_owner: Option<Uuid> =
        sqlx::query_scalar("SELECT created_by FROM webhooks WHERE id = $1")
            .bind(webhook_id)
            .fetch_optional(pool)
            .await
            .unwrap()
            .flatten();
    let has_developer: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_roles WHERE user_id = $1 AND role_id = $2)",
    )
    .bind(target_admin)
    .bind(developer)
    .fetch_one(pool)
    .await
    .unwrap();
    let repo_roles: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM role_assignments ra JOIN roles r ON r.id = ra.role_id \
         WHERE ra.user_id = $1 AND ra.repository_id = $2",
    )
    .bind(target_admin)
    .bind(f.repo_id)
    .fetch_one(pool)
    .await
    .unwrap();
    let grantee: Option<Uuid> =
        sqlx::query_scalar("SELECT principal_id FROM permissions WHERE id = $1")
            .bind(permission_id)
            .fetch_optional(pool)
            .await
            .unwrap();
    let restored_bytes = service.storage.get(&key).await.ok();

    // Clean up before asserting, so a failure leaves no rows behind.
    let _ = sqlx::query("DELETE FROM webhooks WHERE id = $1")
        .bind(webhook_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM permissions WHERE id = $1")
        .bind(permission_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM user_roles WHERE user_id = $1")
        .bind(target_admin)
        .execute(pool)
        .await;
    tdh::cleanup(pool, f.repo_id, target_admin).await;
    f.teardown().await;

    assert_eq!(
        restored.status,
        RestoreStatus::Completed,
        "{:?}",
        restored.errors
    );
    assert!(restored.errors.is_empty(), "{:?}", restored.errors);
    assert_eq!(repo_owner, Some(target_admin), "repository not restored");
    assert_eq!(uploader, Some(target_admin), "artifact not restored");
    assert_eq!(hook_owner, Some(target_admin), "webhook not restored");
    assert_eq!(restored_bytes.as_deref(), Some(bytes.as_slice()));
    if rebind {
        assert!(has_developer, "user_roles row lost on the archived role id");
        assert_eq!(repo_roles, archived_repo_roles, "role_assignments lost");
        assert_eq!(
            grantee,
            Some(target_admin),
            "permission left on the archived id"
        );
        assert!(
            restored.identity_rows_skipped.is_empty(),
            "{:?}",
            restored.identity_rows_skipped
        );
    } else {
        assert!(!has_developer, "global role handed to the namesake");
        assert_eq!(repo_roles, 0, "repository role handed to the namesake");
        assert_eq!(grantee, None, "permission handed to the namesake");
        let mut skipped: Vec<(&str, usize, &[String])> = restored
            .identity_rows_skipped
            .iter()
            .map(|s| (s.table.as_str(), s.rows, s.usernames.as_slice()))
            .collect();
        skipped.sort();
        let name = std::slice::from_ref(&username);
        assert_eq!(
            skipped,
            [
                ("permissions", 1, name),
                ("role_assignments", archived_repo_roles as usize, name),
                ("user_roles", 1, name),
            ]
        );
    }
}

#[derive(Clone, Default)]
struct CapturedLogs(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogs {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CapturedLogs {
    type Writer = CapturedLogs;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// A row that still cannot be restored is an error of the restore, which is
/// then `partial`, and neither the error nor the log carries the row.
#[tokio::test]
async fn a_row_that_fails_makes_the_restore_partial_and_is_named_by_its_key_5856() {
    let Some(f) = tdh::Fixture::setup("local", "generic").await else {
        return;
    };
    let service = service_on(&f);
    // Not a secret, just a value that must not leave the row.
    let marker = format!("row-body-marker-{}", Uuid::new_v4().simple());
    let (token_id, artifact_id) = (Uuid::new_v4(), Uuid::new_v4());
    let key = format!("restore-5856/{}", Uuid::new_v4());
    let bytes = b"bytes of an artifact whose repository is gone".to_vec();
    // Rows as the database writes them, then pointed at ids no server has.
    let pool = &f.pool;
    sqlx::query(
        "INSERT INTO artifacts (id, repository_id, path, name, size_bytes, checksum_sha256, \
         content_type, storage_key) VALUES ($1, $2, $3, 'orphan.bin', $4, $5, \
         'application/octet-stream', $6)",
    )
    .bind(artifact_id)
    .bind(f.repo_id)
    .bind(&marker)
    .bind(bytes.len() as i64)
    .bind(crate::services::artifact_service::ArtifactService::calculate_sha256(&bytes))
    .bind(&key)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO api_tokens (id, user_id, name, token_hash, token_prefix, scopes) \
         VALUES ($1, $2, 'orphan-token', $3, 'ak5856xx', ARRAY['read'])",
    )
    .bind(token_id)
    .bind(f.user_id)
    .bind(&marker)
    .execute(pool)
    .await
    .unwrap();
    let mut artifacts = dump(pool, "artifacts", "id = $1", artifact_id).await;
    let mut tokens = dump(pool, "api_tokens", "id = $1", token_id).await;
    sqlx::query("DELETE FROM artifacts WHERE id = $1")
        .bind(artifact_id)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("DELETE FROM api_tokens WHERE id = $1")
        .bind(token_id)
        .execute(pool)
        .await
        .unwrap();
    artifacts[0]["repository_id"] = serde_json::json!(Uuid::new_v4());
    tokens[0]["user_id"] = serde_json::json!(Uuid::new_v4());
    let tables = [
        ("artifacts", artifacts.into()),
        ("api_tokens", tokens.into()),
    ];
    let backup = archive_tables(&service, &tables, &[(key.clone(), bytes)]).await;

    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    let restored = {
        let _guard = tracing::subscriber::set_default(subscriber);
        service.restore(backup, options()).await.unwrap()
    };
    let logs = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    f.teardown().await;

    assert_eq!(
        restored.status,
        RestoreStatus::Partial,
        "{:?}",
        restored.errors
    );
    for (table, id) in [("artifacts", artifact_id), ("api_tokens", token_id)] {
        let error = restored
            .errors
            .iter()
            .find(|e| e.contains(&format!("into '{table}'")))
            .unwrap_or_else(|| panic!("no error for {table}: {:?}", restored.errors));
        assert!(error.contains(&format!("id={id}")), "{error}");
        assert!(error.contains("foreign key"), "{error}");
        assert!(logs.contains(&format!("id={id}")), "{logs}");
    }
    assert!(
        !restored.errors.iter().any(|e| e.contains(&marker)),
        "{:?}",
        restored.errors
    );
    assert!(!logs.contains(&marker), "row body logged: {logs}");
}

/// A restore must not hand an archived user's API tokens and roles to a
/// different live account that now holds the same username
/// (GHSA-mchp-g5mw-mfrx). Production paths throughout: the token is minted and validated
/// by `AuthService`, the archive rows are what `export_table` (users,
/// api_tokens, user_roles) and `row_to_json` (role_assignments, a content
/// table) write, and the restore is `BackupService::restore` with
/// `restore_database = true` (the handler default).
///
/// Scenario: alice (id A) holds API token T and a global and a repository
/// role. A backup is taken. alice is deleted (offboarded); the cascade drops
/// T and her role rows. A different person is later given the username
/// "alice" (id B, no roles). An admin restores the backup.
///
/// T must not authenticate as B, and B must not gain A's role rows. The
/// restore still completes, names what it left out, and records it on one
/// audit event.
#[tokio::test]
async fn restore_does_not_rebind_a_deleted_users_token_and_roles_to_a_new_namesake() {
    let Some(n) = namesake_restore(false, false).await else {
        return;
    };
    let mut failures = Vec::new();
    if n.token_owner == Some(n.new_alice) {
        failures.push(format!(
            "api_tokens[T].user_id is the NEW user {}",
            n.new_alice
        ));
    }
    if n.authenticates_as == Some(n.new_alice) {
        failures.push(format!(
            "deleted alice's API token now authenticates as the NEW user {}",
            n.new_alice
        ));
    }
    if n.gained_global > 0 {
        failures.push(format!(
            "new alice gained {} global role row(s) of the deleted alice",
            n.gained_global
        ));
    }
    if n.gained_repo > 0 {
        failures.push(format!(
            "new alice gained {} repository role assignment(s) of the deleted alice",
            n.gained_repo
        ));
    }
    assert!(
        failures.is_empty(),
        "restore re-bound a deleted user's identity rows by username:\n{}",
        failures.join("\n")
    );
    assert!(
        !n.old_back,
        "the archived alice row conflicts on the username"
    );
    assert_eq!(
        n.restored.status,
        RestoreStatus::Completed,
        "{:?}",
        n.restored.errors
    );
    assert_eq!(
        n.skipped(),
        [
            ("api_tokens".to_string(), 1),
            ("role_assignments".to_string(), n.archived_repo_roles),
            ("user_roles".to_string(), 1),
        ]
    );
    assert!(n
        .restored
        .identity_rows_skipped
        .iter()
        .all(|s| s.usernames == [n.username.clone()]));
    // One audit event, naming the tables and the username, never the token.
    assert_eq!(n.audit.len(), 1, "{:?}", n.audit);
    let details = n.audit[0].to_string();
    assert!(
        details.contains("api_tokens") && details.contains(&n.username),
        "{details}"
    );
    assert!(
        !details.contains(&n.token),
        "token in the audit event: {details}"
    );
}

/// With `rebind_identities_by_name`, the roles go to the namesake, but the
/// token does not while the email differs: a username alone does not earn a
/// credential.
#[tokio::test]
async fn rebinding_by_name_carries_roles_but_not_a_token_whose_email_differs() {
    let Some(n) = namesake_restore(true, false).await else {
        return;
    };
    assert_eq!(
        n.token_owner, None,
        "token handed over on the username alone"
    );
    assert_eq!(n.authenticates_as, None);
    assert_eq!(n.gained_global, 1, "global role not carried");
    assert_eq!(
        n.gained_repo as usize, n.archived_repo_roles,
        "repo role not carried"
    );
    assert_eq!(
        n.restored.status,
        RestoreStatus::Completed,
        "{:?}",
        n.restored.errors
    );
    assert_eq!(n.skipped(), [("api_tokens".to_string(), 1)]);
    assert_eq!(n.audit.len(), 1, "{:?}", n.audit);
}

/// With `rebind_identities_by_name` and the same email (in another case), the
/// token carries over and authenticates as the live account.
#[tokio::test]
async fn rebinding_by_name_carries_a_token_when_the_email_matches() {
    let Some(n) = namesake_restore(true, true).await else {
        return;
    };
    assert_eq!(n.token_owner, Some(n.new_alice));
    assert_eq!(n.authenticates_as, Some(n.new_alice));
    assert_eq!(n.gained_global, 1);
    assert_eq!(n.gained_repo as usize, n.archived_repo_roles);
    assert_eq!(
        n.restored.status,
        RestoreStatus::Completed,
        "{:?}",
        n.restored.errors
    );
    assert!(n.skipped().is_empty(), "{:?}", n.skipped());
    assert!(n.audit.is_empty(), "{:?}", n.audit);
}

/// What a restore over a namesake left behind.
struct Namesake {
    new_alice: Uuid,
    username: String,
    token: String,
    token_owner: Option<Uuid>,
    authenticates_as: Option<Uuid>,
    gained_global: i64,
    gained_repo: i64,
    archived_repo_roles: usize,
    old_back: bool,
    restored: RestoreResult,
    audit: Vec<serde_json::Value>,
}

impl Namesake {
    fn skipped(&self) -> Vec<(String, usize)> {
        let mut skipped: Vec<_> = self
            .restored
            .identity_rows_skipped
            .iter()
            .map(|s| (s.table.clone(), s.rows))
            .collect();
        skipped.sort();
        skipped
    }
}

/// The scenario above. `same_email` gives the new alice the deleted alice's
/// email, in upper case.
async fn namesake_restore(rebind: bool, same_email: bool) -> Option<Namesake> {
    let f = tdh::Fixture::setup("local", "generic").await?;
    let pool = &f.pool;
    let service = service_on(&f);
    let old_alice = f.user_id;
    let username = f.username.clone();
    let auth = || {
        crate::services::auth_service::AuthService::new(
            pool.clone(),
            Arc::new(f.state.config.clone()),
        )
    };

    // alice's API token, minted by the production path, and a global role.
    let (token, token_id) = auth()
        .generate_api_token(old_alice, "restore-old-alice", vec!["*".into()], None)
        .await
        .expect("mint token");
    let developer: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'developer'")
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
        .bind(old_alice)
        .bind(developer)
        .execute(pool)
        .await
        .unwrap();
    let before = auth()
        .validate_api_token(&token)
        .await
        .expect("T valid before");
    assert_eq!(before.user.id, old_alice);

    // The backup: alice's rows as a full backup writes them.
    let mut conn = pool.acquire().await.unwrap();
    let only = |rows: serde_json::Value, column: &str, id: Uuid| -> serde_json::Value {
        rows.as_array()
            .unwrap()
            .iter()
            .filter(|row| row[column] == id.to_string())
            .cloned()
            .collect::<Vec<_>>()
            .into()
    };
    let users = only(
        BackupService::export_table(&mut conn, "users")
            .await
            .unwrap(),
        "id",
        old_alice,
    );
    let api_tokens = only(
        BackupService::export_table(&mut conn, "api_tokens")
            .await
            .unwrap(),
        "user_id",
        old_alice,
    );
    let user_roles = only(
        BackupService::export_table(&mut conn, "user_roles")
            .await
            .unwrap(),
        "user_id",
        old_alice,
    );
    drop(conn);
    let role_assignments = dump(pool, "role_assignments", "user_id = $1", old_alice).await;
    assert_eq!(
        api_tokens.as_array().unwrap().len(),
        1,
        "T is in the archive"
    );
    assert!(!role_assignments.is_empty(), "fixture grants a repo role");
    let archived_repo_roles = role_assignments.len();
    let old_email = users[0]["email"].as_str().unwrap().to_string();
    let tables = [
        ("users", users),
        ("user_roles", user_roles),
        ("role_assignments", role_assignments.into()),
        ("api_tokens", api_tokens),
    ];
    let backup = archive_tables(&service, &tables, &[]).await;

    // Offboarding: alice is deleted (hard delete, as `DELETE /users/{id}`
    // does); her token and role rows cascade away.
    sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(old_alice)
        .execute(pool)
        .await
        .unwrap();
    let gone = auth().validate_api_token(&token).await;
    assert!(gone.is_err(), "T dead after alice is deleted");

    // A different person now holds the username "alice".
    let new_alice = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active) \
         VALUES ($1, $2, $3, 'unused', 'local', false, true)",
    )
    .bind(new_alice)
    .bind(&username)
    .bind(if same_email {
        old_email.to_uppercase()
    } else {
        format!("new-{new_alice}@test.local")
    })
    .execute(pool)
    .await
    .unwrap();

    let restored = service
        .restore(backup, if rebind { rebinding() } else { options() })
        .await
        .unwrap();

    // A fresh AuthService, so no process cache answers.
    let after = auth().validate_api_token(&token).await;
    let token_owner: Option<Uuid> =
        sqlx::query_scalar("SELECT user_id FROM api_tokens WHERE id = $1")
            .bind(token_id)
            .fetch_optional(pool)
            .await
            .unwrap();
    let gained_global: i64 =
        sqlx::query_scalar("SELECT count(*) FROM user_roles WHERE user_id = $1")
            .bind(new_alice)
            .fetch_one(pool)
            .await
            .unwrap();
    let gained_repo: i64 =
        sqlx::query_scalar("SELECT count(*) FROM role_assignments WHERE user_id = $1")
            .bind(new_alice)
            .fetch_one(pool)
            .await
            .unwrap();
    let old_back: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE id = $1)")
        .bind(old_alice)
        .fetch_one(pool)
        .await
        .unwrap();
    let audit: Vec<serde_json::Value> = sqlx::query_scalar(
        "SELECT details FROM audit_log \
         WHERE action = 'RESTORE_IDENTITY_ROWS_SKIPPED' AND resource_id = $1",
    )
    .bind(backup)
    .fetch_all(pool)
    .await
    .unwrap();
    // Clean up before asserting.
    let _ = sqlx::query("DELETE FROM api_tokens WHERE id = $1")
        .bind(token_id)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM user_roles WHERE user_id = $1")
        .bind(new_alice)
        .execute(pool)
        .await;
    tdh::cleanup(pool, f.repo_id, new_alice).await;
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(new_alice)
        .execute(pool)
        .await;
    f.teardown().await;

    Some(Namesake {
        new_alice,
        username,
        token,
        token_owner,
        authenticates_as: after.ok().map(|v| v.user.id),
        gained_global,
        gained_repo,
        archived_repo_roles,
        old_back,
        restored,
        audit,
    })
}

/// Groups are matched by name like users (GHSA-mchp-g5mw-mfrx): group G1
/// holds bob and a write grant on a repository. A backup is taken, G1 is
/// deleted (which removes that access on purpose), and an unrelated group
/// G2 takes the name. A restore must not put bob in G2 or give G2 the grant;
/// it reports both rows instead.
#[tokio::test]
async fn restore_does_not_rebind_a_deleted_groups_members_and_permissions_to_a_new_namesake() {
    group_namesake_restore(false).await;
}

/// The same restore with `rebind_identities_by_name`: the archived
/// membership and grant go to the group that now holds the name.
#[tokio::test]
async fn rebinding_by_name_carries_a_groups_members_and_permissions() {
    group_namesake_restore(true).await;
}

async fn group_namesake_restore(rebind: bool) {
    let Some(f) = tdh::Fixture::setup("local", "generic").await else {
        return;
    };
    let pool = &f.pool;
    let service = service_on(&f);
    let bob = f.user_id;
    let name = format!("release-{}", Uuid::new_v4().simple());
    let old_group = Uuid::new_v4();
    sqlx::query("INSERT INTO groups (id, name) VALUES ($1, $2)")
        .bind(old_group)
        .bind(&name)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_group_members (user_id, group_id) VALUES ($1, $2)")
        .bind(bob)
        .bind(old_group)
        .execute(pool)
        .await
        .unwrap();
    let permission_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO permissions (id, principal_type, principal_id, target_type, target_id, actions) \
         VALUES ($1, 'group', $2, 'repository', $3, ARRAY['write'])",
    )
    .bind(permission_id)
    .bind(old_group)
    .bind(f.repo_id)
    .execute(pool)
    .await
    .unwrap();
    let tables = [
        (
            "groups",
            dump(pool, "groups", "id = $1", old_group).await.into(),
        ),
        (
            "user_group_members",
            dump(pool, "user_group_members", "group_id = $1", old_group)
                .await
                .into(),
        ),
        (
            "permissions",
            dump(pool, "permissions", "id = $1", permission_id)
                .await
                .into(),
        ),
    ];
    let backup = archive_tables(&service, &tables, &[]).await;

    // G1 is deleted with its access, and an unrelated G2 takes the name.
    for sql in [
        "DELETE FROM permissions WHERE principal_id = $1",
        "DELETE FROM groups WHERE id = $1",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(old_group)
            .execute(pool)
            .await
            .unwrap();
    }
    let new_group = Uuid::new_v4();
    sqlx::query("INSERT INTO groups (id, name) VALUES ($1, $2)")
        .bind(new_group)
        .bind(&name)
        .execute(pool)
        .await
        .unwrap();
    let carol = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active) \
         VALUES ($1, $2, $3, 'unused', 'local', false, true)",
    )
    .bind(carol)
    .bind(format!("carol-{carol}"))
    .bind(format!("carol-{carol}@test.local"))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO user_group_members (user_id, group_id) VALUES ($1, $2)")
        .bind(carol)
        .bind(new_group)
        .execute(pool)
        .await
        .unwrap();

    let restored = service
        .restore(backup, if rebind { rebinding() } else { options() })
        .await
        .unwrap();

    let bob_joined: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM user_group_members WHERE user_id = $1 AND group_id = $2)",
    )
    .bind(bob)
    .bind(new_group)
    .fetch_one(pool)
    .await
    .unwrap();
    let granted: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM permissions WHERE principal_type = 'group' \
         AND principal_id = $1 AND 'write' = ANY(actions))",
    )
    .bind(new_group)
    .fetch_one(pool)
    .await
    .unwrap();
    let old_back: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM groups WHERE id = $1)")
        .bind(old_group)
        .fetch_one(pool)
        .await
        .unwrap();
    // Clean up before asserting.
    for id in [old_group, new_group] {
        let _ = sqlx::query("DELETE FROM permissions WHERE principal_id = $1")
            .bind(id)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM groups WHERE id = $1")
            .bind(id)
            .execute(pool)
            .await;
    }
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(carol)
        .execute(pool)
        .await;
    f.teardown().await;

    assert_eq!(
        restored.status,
        RestoreStatus::Completed,
        "{:?}",
        restored.errors
    );
    assert!(restored.errors.is_empty(), "{:?}", restored.errors);
    assert!(!old_back, "the archived group conflicts on the name");
    let mut skipped: Vec<(String, usize, Vec<String>)> = restored
        .identity_rows_skipped
        .iter()
        .map(|s| (s.table.clone(), s.rows, s.groups.clone()))
        .collect();
    skipped.sort();
    if rebind {
        assert!(bob_joined, "membership not carried with the option");
        assert!(granted, "group permission not carried with the option");
        assert!(skipped.is_empty(), "{skipped:?}");
    } else {
        assert!(!bob_joined, "bob joined a group he was never in");
        assert!(!granted, "the new group gained the deleted group's grant");
        assert_eq!(
            skipped,
            [
                ("permissions".to_string(), 1, vec![name.clone()]),
                ("user_group_members".to_string(), 1, vec![name.clone()]),
            ]
        );
    }
}

/// An archived user whose id still exists here, under a new username, is
/// the same account. Its rows restore onto it by id, even with the option
/// on, and not onto whoever holds its old username now.
#[tokio::test]
async fn restore_keeps_an_archived_users_rows_on_the_same_account_after_a_rename() {
    let Some(f) = tdh::Fixture::setup("local", "generic").await else {
        return;
    };
    let pool = &f.pool;
    let service = service_on(&f);
    let renamed = f.user_id;
    let developer: Uuid = sqlx::query_scalar("SELECT id FROM roles WHERE name = 'developer'")
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO user_roles (user_id, role_id) VALUES ($1, $2)")
        .bind(renamed)
        .bind(developer)
        .execute(pool)
        .await
        .unwrap();
    let tables = [
        (
            "users",
            dump(pool, "users", "id = $1", renamed).await.into(),
        ),
        (
            "user_roles",
            dump(pool, "user_roles", "user_id = $1", renamed)
                .await
                .into(),
        ),
    ];
    let backup = archive_tables(&service, &tables, &[]).await;

    // The account is renamed and loses the role; someone else takes the old
    // username.
    sqlx::query("DELETE FROM user_roles WHERE user_id = $1")
        .bind(renamed)
        .execute(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE users SET username = username || '-old' WHERE id = $1")
        .bind(renamed)
        .execute(pool)
        .await
        .unwrap();
    let other = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active) \
         VALUES ($1, $2, $3, 'unused', 'local', false, true)",
    )
    .bind(other)
    .bind(&f.username)
    .bind(format!("other-{other}@test.local"))
    .execute(pool)
    .await
    .unwrap();

    let restored = service.restore(backup, rebinding()).await.unwrap();

    let roles_of = |id: Uuid| {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM user_roles WHERE user_id = $1")
            .bind(id)
            .fetch_one(pool)
    };
    let back_on_account = roles_of(renamed).await.unwrap();
    let on_namesake = roles_of(other).await.unwrap();
    for id in [renamed, other] {
        let _ = sqlx::query("DELETE FROM user_roles WHERE user_id = $1")
            .bind(id)
            .execute(pool)
            .await;
    }
    let _ = sqlx::query("DELETE FROM users WHERE id = $1")
        .bind(other)
        .execute(pool)
        .await;
    f.teardown().await;

    assert_eq!(
        restored.status,
        RestoreStatus::Completed,
        "{:?}",
        restored.errors
    );
    assert_eq!(
        on_namesake, 0,
        "the role went to the account that took the old username"
    );
    assert_eq!(
        back_on_account, 1,
        "the role did not come back to the renamed account"
    );
    assert!(
        restored.identity_rows_skipped.is_empty(),
        "{:?}",
        restored.identity_rows_skipped
    );
}

/// An admin's API token minted a service account's token, so the child row
/// names the admin's as its parent. The restore holds the admin's token back
/// (the username is a namesake's here) and must still bring the service
/// account's token back, without the link, instead of failing its foreign
/// key (GHSA-mchp-g5mw-mfrx).
#[tokio::test]
async fn restore_keeps_a_token_another_user_minted_with_a_held_back_one() {
    let Some(f) = tdh::Fixture::setup("local", "generic").await else {
        return;
    };
    let pool = &f.pool;
    let service = service_on(&f);
    let old_admin = f.user_id;
    let (account, _) = tdh::create_user(pool).await;
    let (parent, child) = (Uuid::new_v4(), Uuid::new_v4());
    for (id, user, link) in [(parent, old_admin, None), (child, account, Some(parent))] {
        let prefix = id.simple().to_string()[..8].to_string();
        sqlx::query(
            "INSERT INTO api_tokens \
             (id, user_id, name, token_hash, token_prefix, scopes, parent_token_id) \
             VALUES ($1, $2, $3, $4, $5, ARRAY['read:artifacts'], $6)",
        )
        .bind(id)
        .bind(user)
        .bind(format!("minted-{prefix}"))
        .bind(format!("placeholder-hash-{id}"))
        .bind(&prefix)
        .bind(link)
        .execute(pool)
        .await
        .unwrap();
    }
    let mut tokens = dump(pool, "api_tokens", "id = $1", parent).await;
    tokens.extend(dump(pool, "api_tokens", "id = $1", child).await);
    let tables = [
        (
            "users",
            dump(pool, "users", "id = $1", old_admin).await.into(),
        ),
        ("api_tokens", tokens.into()),
    ];
    let backup = archive_tables(&service, &tables, &[]).await;

    // The target: neither token, and another account under the admin's name.
    for (sql, id) in [
        ("DELETE FROM api_tokens WHERE id = $1", child),
        ("DELETE FROM users WHERE id = $1", old_admin),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }
    let new_admin = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO users (id, username, email, password_hash, auth_provider, is_admin, is_active) \
         VALUES ($1, $2, $3, 'unused', 'local', false, true)",
    )
    .bind(new_admin)
    .bind(&f.username)
    .bind(format!("new-{new_admin}@test.local"))
    .execute(pool)
    .await
    .unwrap();

    let restored = service.restore(backup, options()).await.unwrap();

    let rows: Vec<(Uuid, Uuid, Option<Uuid>)> =
        sqlx::query_as("SELECT id, user_id, parent_token_id FROM api_tokens WHERE id = ANY($1)")
            .bind(&[parent, child][..])
            .fetch_all(pool)
            .await
            .unwrap();
    for id in [new_admin, account] {
        tdh::cleanup_user(pool, id).await;
    }
    f.teardown().await;

    assert_eq!(
        restored.status,
        RestoreStatus::Completed,
        "{:?}",
        restored.errors
    );
    assert_eq!(rows, [(child, account, None)]);
}
