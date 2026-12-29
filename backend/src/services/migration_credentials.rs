//! Encryption keys for the source-connection credentials a migration uses
//! (`source_connections.credentials_enc`).
//!
//! New credentials are encrypted with `MIGRATION_ENCRYPTION_KEY`, or with
//! `JWT_SECRET` when that is not set, the same rule `SSO_ENCRYPTION_KEY`
//! follows. The backend does not start without `JWT_SECRET`, so no install is
//! left without a private key.
//!
//! Releases before GHSA-jjvh-93qm-xp34 was fixed used a passphrase built into
//! the source instead of `JWT_SECRET`. Rows written that way stay readable, and
//! [`run_reencryption`] moves them to the current key.

use std::time::Duration;

use sqlx::PgPool;
use uuid::Uuid;

use crate::services::encryption::{decrypt_credentials, encrypt_credentials};

/// The passphrase earlier releases used when `MIGRATION_ENCRYPTION_KEY` was
/// not set. It is public: only ever decrypt with it.
pub(crate) const BUILT_IN_KEY: &str = "artifact-keeper-default-migration-key-dev-only";

/// The key for new credentials, and the older private ones a stored row may
/// still be encrypted with. [`BUILT_IN_KEY`] is always tried last.
pub struct MigrationKeys {
    current: Option<String>,
    older: Vec<String>,
}

/// The key that opens a stored row.
#[derive(Debug, PartialEq)]
enum StoredUnder {
    Current,
    /// An older private key, with the credentials it opened.
    Older(String),
    /// The public built-in key, with the credentials it opened.
    BuiltIn(String),
    /// No key this process knows.
    Unknown,
}

impl MigrationKeys {
    /// Read the keys from the environment (or their `_FILE` forms). A
    /// configured file that cannot be read is an error (#4142), not "unset".
    pub fn from_env() -> Result<Self, String> {
        Ok(Self::new(
            crate::config::secret_or_env("MIGRATION_ENCRYPTION_KEY")?,
            crate::config::secret_or_env("JWT_SECRET")?,
        ))
    }

    /// A blank value counts as unset (compose passes an empty one through), and
    /// so does the built-in passphrase given as `MIGRATION_ENCRYPTION_KEY`.
    /// Earlier releases did encrypt with a value of only spaces, so one is
    /// still tried for decryption.
    fn new(migration_key: Option<String>, jwt_secret: Option<String>) -> Self {
        let (mut usable, blank): (Vec<String>, Vec<String>) = [migration_key, jwt_secret]
            .into_iter()
            .flatten()
            .filter(|key| !key.is_empty() && key != BUILT_IN_KEY)
            .partition(|key| !key.trim().is_empty());
        let current = (!usable.is_empty()).then(|| usable.remove(0));
        usable.extend(blank);
        Self {
            current,
            older: usable,
        }
    }

    /// Encrypt credentials for storage with the current key.
    pub fn encrypt(&self, credentials_json: &str) -> Result<Vec<u8>, String> {
        let key = self.current.as_deref().ok_or(
            "Neither MIGRATION_ENCRYPTION_KEY nor JWT_SECRET is set. \
             One is needed to encrypt source-connection credentials.",
        )?;
        Ok(encrypt_credentials(credentials_json, key))
    }

    /// Decrypt stored credentials with the current key or an older one. The
    /// encryption is authenticated, so a wrong key fails and never returns
    /// other bytes.
    pub fn decrypt(&self, encrypted: &[u8]) -> Result<String, String> {
        self.current
            .iter()
            .chain(&self.older)
            .map(String::as_str)
            .chain([BUILT_IN_KEY])
            .find_map(|key| decrypt_credentials(encrypted, key).ok())
            .ok_or_else(|| {
                "no configured key opens them. MIGRATION_ENCRYPTION_KEY (or JWT_SECRET, \
                 which is used when it is not set) differs from the key they were stored \
                 with. Restore that key, or create the connection again."
                    .to_string()
            })
    }

    fn stored_under(&self, encrypted: &[u8]) -> StoredUnder {
        let open = |key: &String| decrypt_credentials(encrypted, key).ok();
        if self.current.as_ref().and_then(open).is_some() {
            StoredUnder::Current
        } else if let Some(credentials) = self.older.iter().find_map(open) {
            StoredUnder::Older(credentials)
        } else if let Ok(credentials) = decrypt_credentials(encrypted, BUILT_IN_KEY) {
            StoredUnder::BuiltIn(credentials)
        } else {
            StoredUnder::Unknown
        }
    }
}

/// The key a stored connection is encrypted with, as the connection API shows
/// it: `current`, `older` (a private key this process also knows), `built_in`
/// (the public one), `unreadable` (no configured key opens it), or `unknown`
/// when a configured key file cannot be read.
pub fn credentials_key(encrypted: &[u8]) -> &'static str {
    match MigrationKeys::from_env().map(|keys| keys.stored_under(encrypted)) {
        Ok(StoredUnder::Current) => "current",
        Ok(StoredUnder::Older(_)) => "older",
        Ok(StoredUnder::BuiltIn(_)) => "built_in",
        Ok(StoredUnder::Unknown) => "unreadable",
        Err(_) => "unknown",
    }
}

/// How long after the first start of a release with this pass the rows under
/// the built-in key stay as they are, and the time between passes.
const REENCRYPT_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// The `system_settings` row whose `created_at` is that first start.
const FIRST_START_SETTING: &str = "migration.credentials_reencryption_first_start";

/// What a re-encryption pass found.
#[derive(Debug, Default, PartialEq)]
struct ReencryptCounts {
    /// Rows under the current key, those another replica just moved included.
    current: u64,
    /// Rows this pass moved to the current key.
    moved: u64,
    /// Rows left under the built-in key.
    built_in: u64,
    /// Rows no known key opens.
    unreadable: u64,
}

impl ReencryptCounts {
    /// Whether every stored row is now under the current key.
    fn done(&self) -> bool {
        self.built_in == 0 && self.unreadable == 0
    }
}

/// Re-encrypt stored credentials for as long as the process runs.
///
/// Rows under an older private key move at once: no earlier release could read
/// them, and an operator replacing a leaked `JWT_SECRET` must not have to
/// wait. Rows under the built-in key wait for an hour, because an earlier
/// release cannot read a row that has moved: a rolling upgrade can finish, and
/// one that is rolled back early leaves those rows as they were. The hour
/// counts from a time in the database, so restarts do not extend it. The pass
/// repeats, because a replica of an earlier release may still store a row under
/// the built-in key. Rows are not left until they are next used: a connection
/// nobody uses again would keep the public key for good.
pub async fn run_reencryption(db: PgPool) {
    let mut was_done = None;
    loop {
        let mut next_pass = REENCRYPT_INTERVAL;
        match reencryption_pass(&db).await {
            Ok((counts, wait)) => {
                // Always after a start, then only when there is news.
                if counts.moved > 0 || was_done != Some(counts.done()) {
                    log_pass(&counts, wait);
                }
                was_done = Some(counts.done());
                if !wait.is_zero() {
                    next_pass = wait;
                }
            }
            Err(e) => tracing::warn!("Stored migration credentials not re-encrypted: {e}"),
        }
        tokio::time::sleep(next_pass).await;
    }
}

/// One pass, and how long rows under the built-in key still have to wait.
async fn reencryption_pass(db: &PgPool) -> Result<(ReencryptCounts, Duration), String> {
    let keys = MigrationKeys::from_env()?;
    let wait = built_in_wait(db, FIRST_START_SETTING)
        .await
        .map_err(|e| e.to_string())?;
    let counts = reencrypt_stored_credentials(db, &keys, wait.is_zero()).await?;
    Ok((counts, wait))
}

/// What is left of the hour that started when `setting` was first stored. The
/// first caller stores it; the database's clock is used throughout.
async fn built_in_wait(db: &PgPool, setting: &str) -> Result<Duration, sqlx::Error> {
    sqlx::query(
        "INSERT INTO system_settings (key, value, description) \
         VALUES ($1, 'true', 'Its created_at is the first start of a release that \
         re-encrypts stored migration credentials') \
         ON CONFLICT (key) DO NOTHING",
    )
    .bind(setting)
    .execute(db)
    .await?;
    let elapsed: i64 = sqlx::query_scalar(
        "SELECT EXTRACT(EPOCH FROM NOW() - created_at)::bigint \
         FROM system_settings WHERE key = $1",
    )
    .bind(setting)
    .fetch_one(db)
    .await?;
    Ok(REENCRYPT_INTERVAL.saturating_sub(Duration::from_secs(elapsed.max(0).unsigned_abs())))
}

fn log_pass(counts: &ReencryptCounts, wait: Duration) {
    if counts.done() {
        tracing::info!(
            current = counts.current,
            moved = counts.moved,
            "All stored migration credentials are encrypted with the current key"
        );
        return;
    }
    if counts.built_in > 0 {
        tracing::warn!(
            rows = counts.built_in,
            seconds_left = wait.as_secs(),
            "Stored migration credentials are still encrypted with the public key built into \
             earlier releases. They are re-encrypted when the time left is over"
        );
    }
    if counts.unreadable > 0 {
        tracing::warn!(
            rows = counts.unreadable,
            "Stored migration credentials open with neither MIGRATION_ENCRYPTION_KEY nor \
             JWT_SECRET. Restore the key they were stored with, or create the connections again"
        );
    }
}

/// Move stored connections to the current key, those under the built-in key
/// only when `move_built_in`. Safe to run on several replicas at once: a row is
/// replaced only while it still holds the bytes that were read, so the first
/// replica wins and the others change nothing.
async fn reencrypt_stored_credentials(
    db: &PgPool,
    keys: &MigrationKeys,
    move_built_in: bool,
) -> Result<ReencryptCounts, String> {
    let rows: Vec<(Uuid, Vec<u8>)> =
        sqlx::query_as("SELECT id, credentials_enc FROM source_connections")
            .fetch_all(db)
            .await
            .map_err(|e| e.to_string())?;

    let mut counts = ReencryptCounts::default();
    for (id, stored) in rows {
        let credentials = match keys.stored_under(&stored) {
            StoredUnder::Older(credentials) => credentials,
            StoredUnder::BuiltIn(credentials) if move_built_in => credentials,
            StoredUnder::BuiltIn(_) => {
                counts.built_in += 1;
                continue;
            }
            StoredUnder::Current => {
                counts.current += 1;
                continue;
            }
            StoredUnder::Unknown => {
                counts.unreadable += 1;
                continue;
            }
        };
        let changed = sqlx::query(
            "UPDATE source_connections SET credentials_enc = $1 \
             WHERE id = $2 AND credentials_enc = $3",
        )
        .bind(keys.encrypt(&credentials)?)
        .bind(id)
        .bind(stored)
        .execute(db)
        .await
        .map_err(|e| e.to_string())?
        .rows_affected();
        counts.moved += changed;
        counts.current += 1 - changed.min(1);
    }
    Ok(counts)
}

#[cfg(ak_test_shard = "services-1")]
#[cfg(test)]
mod tests {
    use super::*;

    const CREDS: &str = r#"{"token":"source-admin-token"}"#;

    fn keys(migration_key: Option<&str>, jwt_secret: Option<&str>) -> MigrationKeys {
        MigrationKeys::new(
            migration_key.map(str::to_string),
            jwt_secret.map(str::to_string),
        )
    }

    /// GHSA-jjvh-93qm-xp34: whatever is configured, new credentials must not
    /// open with the passphrase that is published in the source.
    #[test]
    fn new_credentials_never_use_the_built_in_key() {
        for (migration_key, jwt_secret, used) in [
            (Some("migration-key"), Some("jwt-secret"), "migration-key"),
            (Some("migration-key"), None, "migration-key"),
            (None, Some("jwt-secret"), "jwt-secret"),
            (Some(""), Some("jwt-secret"), "jwt-secret"),
            (Some("  "), Some("jwt-secret"), "jwt-secret"),
            (Some(BUILT_IN_KEY), Some("jwt-secret"), "jwt-secret"),
        ] {
            let encrypted = keys(migration_key, jwt_secret)
                .encrypt(CREDS)
                .expect("a private key is configured");
            assert!(
                decrypt_credentials(&encrypted, BUILT_IN_KEY).is_err(),
                "{migration_key:?} / {jwt_secret:?} encrypted with the built-in key"
            );
            assert_eq!(decrypt_credentials(&encrypted, used).unwrap(), CREDS);
        }
    }

    #[test]
    fn encrypting_without_any_private_key_is_refused() {
        for migration_key in [None, Some(""), Some("  "), Some(BUILT_IN_KEY)] {
            let err = keys(migration_key, None).encrypt(CREDS).unwrap_err();
            assert!(err.contains("MIGRATION_ENCRYPTION_KEY"), "{err}");
        }
    }

    /// An upgrade, and setting `MIGRATION_ENCRYPTION_KEY` later, must not lose
    /// the connections that are already stored.
    #[test]
    fn credentials_stored_under_an_older_key_stay_readable() {
        let configured = keys(Some("migration-key"), Some("jwt-secret"));
        for older in [BUILT_IN_KEY, "jwt-secret", "migration-key"] {
            let stored = encrypt_credentials(CREDS, older);
            assert_eq!(configured.decrypt(&stored).unwrap(), CREDS);
        }
        let stored = encrypt_credentials(CREDS, BUILT_IN_KEY);
        assert_eq!(
            keys(None, Some("jwt-secret")).decrypt(&stored).unwrap(),
            CREDS
        );

        let foreign = encrypt_credentials(CREDS, "some-other-key");
        let err = configured.decrypt(&foreign).unwrap_err();
        assert!(err.contains("MIGRATION_ENCRYPTION_KEY"), "{err}");
        assert!(err.contains("JWT_SECRET"), "{err}");
        assert!(configured.decrypt(&[1, 2, 3]).is_err());
    }

    #[test]
    fn stored_rows_are_told_apart_by_key() {
        let keys = keys(Some("migration-key"), Some("jwt-secret"));
        let under = |key: &str| keys.stored_under(&encrypt_credentials(CREDS, key));
        assert_eq!(under("migration-key"), StoredUnder::Current);
        assert_eq!(under("jwt-secret"), StoredUnder::Older(CREDS.to_string()));
        assert_eq!(under(BUILT_IN_KEY), StoredUnder::BuiltIn(CREDS.to_string()));
        assert_eq!(under("some-other-key"), StoredUnder::Unknown);

        // Earlier releases encrypted with a value of only spaces.
        let blank = self::keys(Some("  "), Some("jwt-secret"));
        let stored = encrypt_credentials(CREDS, "  ");
        assert_eq!(
            blank.stored_under(&stored),
            StoredUnder::Older(CREDS.to_string())
        );
    }

    #[test]
    fn a_pass_is_done_when_no_row_is_left_behind() {
        let counts = |built_in, unreadable| ReencryptCounts {
            current: 3,
            moved: 1,
            built_in,
            unreadable,
        };
        assert!(counts(0, 0).done());
        assert!(!counts(1, 0).done());
        assert!(!counts(0, 1).done());
    }

    /// The hour must not start again with every process.
    #[tokio::test]
    async fn the_wait_counts_from_the_first_start_in_the_database() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let setting = format!("test.reencryption-{}", Uuid::new_v4());
        let first = built_in_wait(&pool, &setting).await.expect("first start");
        sqlx::query(
            "UPDATE system_settings SET created_at = NOW() - INTERVAL '50 minutes' WHERE key = $1",
        )
        .bind(&setting)
        .execute(&pool)
        .await
        .expect("age the row");
        let restarted = built_in_wait(&pool, &setting).await.expect("restart");
        sqlx::query(
            "UPDATE system_settings SET created_at = NOW() - INTERVAL '2 hours' WHERE key = $1",
        )
        .bind(&setting)
        .execute(&pool)
        .await
        .expect("age the row");
        let later = built_in_wait(&pool, &setting).await.expect("later restart");
        sqlx::query("DELETE FROM system_settings WHERE key = $1")
            .bind(&setting)
            .execute(&pool)
            .await
            .expect("clean up");

        assert!(first > Duration::from_secs(55 * 60), "{first:?}");
        assert!(restarted <= Duration::from_secs(10 * 60), "{restarted:?}");
        assert!(restarted > Duration::from_secs(5 * 60), "{restarted:?}");
        assert_eq!(later, Duration::ZERO, "the pass at startup moves the rows");
    }

    #[tokio::test]
    async fn reencryption_moves_stored_rows_off_the_built_in_key() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        // The environment's own keys, because the pass covers every row of the
        // shared test database: any other key would break concurrent tests.
        let keys = MigrationKeys::from_env().expect("keys");
        if keys.current.is_none() {
            eprintln!("skipping: neither MIGRATION_ENCRYPTION_KEY nor JWT_SECRET is set");
            return;
        }

        let mut ids = Vec::new();
        let unreadable = vec![1u8, 2, 3];
        for stored in [encrypt_credentials(CREDS, BUILT_IN_KEY), unreadable.clone()] {
            let id: Uuid = sqlx::query_scalar(
                "INSERT INTO source_connections (name, url, auth_type, credentials_enc, source_type) \
                 VALUES ($1, 'https://source.example.com', 'api_token', $2, 'artifactory') \
                 RETURNING id",
            )
            .bind(format!("reencrypt-{}", Uuid::new_v4()))
            .bind(stored)
            .fetch_one(&pool)
            .await
            .expect("seed connection");
            ids.push(id);
        }

        // As at startup, then as an hour later. Other tests use the same table,
        // so only these two rows are looked at, not the counts.
        let mut after = Vec::new();
        for move_built_in in [false, true] {
            reencrypt_stored_credentials(&pool, &keys, move_built_in)
                .await
                .expect("re-encrypt");
            for id in &ids {
                let stored: Vec<u8> = sqlx::query_scalar(
                    "SELECT credentials_enc FROM source_connections WHERE id = $1",
                )
                .bind(id)
                .fetch_one(&pool)
                .await
                .expect("read connection");
                after.push(stored);
            }
        }
        sqlx::query("DELETE FROM source_connections WHERE id = ANY($1)")
            .bind(&ids)
            .execute(&pool)
            .await
            .expect("clean up");

        assert_eq!(
            keys.stored_under(&after[0]),
            StoredUnder::BuiltIn(CREDS.to_string()),
            "an earlier release can still read the row right after an upgrade"
        );
        assert_eq!(keys.stored_under(&after[2]), StoredUnder::Current);
        assert_eq!(keys.decrypt(&after[2]).unwrap(), CREDS);
        assert_eq!(after[3], unreadable, "a row no key opens is left alone");
    }
}
