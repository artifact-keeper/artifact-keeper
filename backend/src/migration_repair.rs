//! Pre-migration recovery for installations whose `_sqlx_migrations` table
//! contains stale checksums that would otherwise abort startup with
//! `Migration(VersionMismatch(n))`.
//!
//! Two distinct cases are handled here, both keyed on stored checksums so
//! each function is a strict no-op on databases that do not exhibit the
//! exact corruption it knows how to recover from.
//!
//! 1. `repair_legacy_073_checksum` - the duplicate-073 collision on `main`
//!    that was open between PR #975 (forward-port of download-ticket
//!    cascade into main as `073_download_tickets_cascade.sql`, colliding
//!    with the existing `073_account_lockout.sql`) and PR #1138 (rename to
//!    083). Issue #1129.
//!
//! 2. `repair_release_1_1_9_divergence` - the migration-slot divergence
//!    between `release/1.1.x` (v1.1.9) and `main` for slots 73, 74, 75.
//!    v1.1.9 customers upgrading to v1.2.0-rc.1 hit `VersionMismatch(73)`
//!    because their `_sqlx_migrations` rows still carry the v1.1.9 file
//!    checksums while the new release ships entirely different files at
//!    those slots. Issue #1277.

use sqlx::PgPool;

use crate::error::{AppError, Result};

/// Repair a stale `_sqlx_migrations` row for version 73 that was left over
/// by the duplicate-073 bug fixed in #1138.
///
/// Between PR #975 (forward-port of download-ticket cascade) and PR #1138
/// (rename to 083), the migrations directory contained two files numbered
/// 073: `073_account_lockout.sql` and `073_download_tickets_cascade.sql`.
/// Postgres only kept whichever row `sqlx migrate run` inserted first,
/// with that file's checksum. After #1138 renamed the colliding file to
/// 083, the surviving 073 file on disk (`073_account_lockout.sql`) may
/// differ from what the DB stored, and `sqlx migrate run` then aborts
/// with `Migration(VersionMismatch(73))` before applying any newer
/// migration (issue #1129).
///
/// This pre-migration step looks at the DB and only acts when both halves
/// of the broken state are present: the lockout schema (proof
/// account_lockout was applied at some point) AND the `_sqlx_migrations`
/// row for version 73 whose checksum no longer matches the current file.
/// In that exact case we rewrite the stored checksum to the current
/// file's checksum so the migrator can move on. The check is
/// conservative; if either signal is missing we leave the row alone so
/// unrelated checksum drift still surfaces as a startup error.
pub async fn repair_legacy_073_checksum(db: &PgPool) -> Result<()> {
    // Skip when the table doesn't exist yet (fresh DB) or when no row
    // for version 73 has been recorded.
    let table_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = '_sqlx_migrations')",
    )
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    if !table_exists {
        return Ok(());
    }

    let stored_checksum: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = 73")
            .fetch_optional(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    let Some(stored) = stored_checksum else {
        return Ok(());
    };

    // Confirm the lockout migration was previously applied by checking
    // for one of its columns. If the column is absent, this row predates
    // the duplicate and is unrelated to the bug we're repairing.
    let lockout_applied: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
         WHERE table_name = 'users' AND column_name = 'failed_login_attempts')",
    )
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    if !lockout_applied {
        return Ok(());
    }

    let current_file = include_str!("../migrations/073_account_lockout.sql");
    use sha2::{Digest, Sha384};
    let mut hasher = Sha384::new();
    hasher.update(current_file.as_bytes());
    let current_checksum = hasher.finalize().to_vec();

    if stored == current_checksum {
        return Ok(());
    }

    tracing::warn!(
        event = "migration_073_checksum_repair",
        "Detected stale checksum for migration 073 (account_lockout). \
         Rewriting _sqlx_migrations row so the migrator can proceed. \
         This is a one-time recovery for installations affected by the \
         duplicate-073 bug fixed in #1138."
    );
    sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = 73")
        .bind(&current_checksum)
        .execute(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}

// SHA-384 checksums of the v1.1.9 release files. Identical across
// v1.1.9-rc.1 through v1.1.9 (verified by re-hashing every tagged
// release). These never change in the wild because the tags are
// immutable, so they can be hard-coded as the detection key.
const V1_1_9_CHECKSUM_073: [u8; 48] = [
    0xeb, 0x25, 0xe9, 0xf5, 0x22, 0x0f, 0x6f, 0xff, 0xfd, 0x31, 0xdb, 0x25, 0x6e, 0x6a, 0x95, 0xca,
    0x2f, 0xff, 0x24, 0xcf, 0x5b, 0xf4, 0xe0, 0xa0, 0x44, 0xcf, 0x26, 0x03, 0x07, 0x10, 0x33, 0x9d,
    0x77, 0x6e, 0xba, 0xfd, 0x3a, 0x29, 0x64, 0x33, 0xbe, 0xae, 0x0a, 0xcb, 0xa3, 0x05, 0xcd, 0x5a,
];
const V1_1_9_CHECKSUM_074: [u8; 48] = [
    0x14, 0xc8, 0xec, 0x2c, 0x35, 0x9e, 0xbd, 0xe9, 0xa3, 0x78, 0xe8, 0xa8, 0x83, 0x87, 0xfb, 0x21,
    0xca, 0x77, 0xf0, 0x67, 0x7a, 0x25, 0x12, 0x73, 0xe9, 0x29, 0x5b, 0x4e, 0x1b, 0xa8, 0xf1, 0xfb,
    0xac, 0x8d, 0xe6, 0xca, 0x69, 0x9b, 0x46, 0x05, 0xb0, 0xd0, 0xa0, 0x5b, 0x49, 0xb2, 0x5f, 0x53,
];
const V1_1_9_CHECKSUM_075: [u8; 48] = [
    0x7a, 0x77, 0x96, 0x2a, 0x2f, 0xad, 0xf2, 0x2d, 0x30, 0xb3, 0x18, 0xe4, 0x44, 0xbb, 0xd4, 0x1f,
    0x68, 0xba, 0x45, 0x7b, 0x47, 0x0a, 0xb5, 0xea, 0x36, 0xa0, 0xaa, 0x3e, 0x8c, 0x63, 0xaf, 0xae,
    0x5f, 0x5f, 0x8f, 0x7d, 0x6e, 0x08, 0x29, 0x09, 0x25, 0x3b, 0xd9, 0xe2, 0x93, 0x86, 0x30, 0xdf,
];

/// Repair stale `_sqlx_migrations` rows for versions 73, 74, 75 left by
/// an upgrade from `release/1.1.x` (v1.1.9) into `main` (v1.2.0+). See
/// issue #1277.
///
/// The `release/1.1.x` branch and `main` independently consumed migration
/// slots 73, 74, 75 with different files:
///
/// | Version | release/1.1.x file              | main file                 |
/// |---------|---------------------------------|---------------------------|
/// |   73    | `download_tickets_cascade.sql`  | `account_lockout.sql`     |
/// |   74    | `used_refresh_jtis.sql`         | `password_history.sql`    |
/// |   75    | `flag_legacy_unverified_scans`  | `quarantine_period.sql`   |
///
/// On `main`, the `release/1.1.x` content was re-numbered to higher
/// slots (083 for `download_tickets_cascade`, 091 for `refresh_token_jti`
/// which supersedes `used_refresh_jtis`). A customer running v1.1.9 has
/// the `release/1.1.x` checksums in `_sqlx_migrations` for rows 73-75.
/// When they pull v1.2.0-rc.1, `sqlx migrate run` compares the on-disk
/// file checksums for slots 73-75 to the stored checksums, sees a
/// mismatch, and aborts with `Migration(VersionMismatch(73))` before
/// applying any newer migration.
///
/// This pre-migration step detects that exact upgrade path by matching
/// the stored checksums against the known v1.1.9 file SHA-384s, then:
///
/// 1. Applies the schemas that `main`'s 073/074/075 introduce, which are
///    additive over the v1.1.9 schema and not present on the customer's
///    DB (account lockout columns, password_history table,
///    quarantine_period constraint update + column + index). Each
///    statement is written idempotently (`IF NOT EXISTS` / `DROP
///    CONSTRAINT IF EXISTS`) so a retried boot after a partial failure
///    is safe.
/// 2. Rewrites the stored checksums for rows 73-75 to the current file
///    SHA-384s, so `sqlx migrate run` no longer aborts on the mismatch.
///
/// The downstream `main` migrations that re-introduce the v1.1.9 schema
/// (083 `download_tickets_cascade`, 091 `refresh_token_jti`) are
/// themselves idempotent on these databases - 083 uses a `DO` block with
/// `IF NOT NULL` before the `DROP CONSTRAINT` plus a re-`ADD CONSTRAINT`
/// (which simply re-issues the same `ON DELETE CASCADE` already present
/// from v1.1.9's 073), and 091 uses `CREATE TABLE IF NOT EXISTS` /
/// `CREATE INDEX IF NOT EXISTS`. The pre-existing `used_refresh_jtis`
/// table from v1.1.9 is left in place (unused by main code paths but
/// harmless); operators may drop it manually once confident the new
/// `refresh_token_jti` machinery is healthy.
///
/// The detection key is the v1.1.9 file SHA-384, so this function is a
/// strict no-op on:
///   * fresh installs (table missing or rows missing),
///   * installs that never ran v1.1.9 (different checksums),
///   * installs already repaired by a previous boot (checksums match
///     current files).
pub async fn repair_release_1_1_9_divergence(db: &PgPool) -> Result<()> {
    // Skip on fresh installs - no _sqlx_migrations table yet. `to_regclass`
    // resolves the unqualified table name against the connection's
    // search_path (rather than scanning every schema like
    // information_schema.tables would), which both matches sqlx's own
    // resolution rules for the production migrator and keeps the schema-
    // isolated unit tests in this module from picking up an unrelated
    // `_sqlx_migrations` in the public schema.
    let table_exists: bool =
        sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    if !table_exists {
        return Ok(());
    }

    // This is a FROM-less SELECT of three scalar sub-queries, so PostgreSQL
    // always returns exactly one row. When a migration row (73/74/75) is
    // absent, its sub-query yields SQL NULL rather than a missing row, so
    // `fetch_optional` returns `Some((NULL, NULL, NULL))` - never `None`.
    // Decode into `Option<Vec<u8>>` columns so an absent row surfaces as
    // `None` instead of failing to decode a NULL into `Vec<u8>` (which would
    // abort startup and cause a restart loop; see #2456).
    type ChecksumRow = (Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>);
    let row: Option<ChecksumRow> = sqlx::query_as(
        "SELECT \
             (SELECT checksum FROM _sqlx_migrations WHERE version = 73), \
             (SELECT checksum FROM _sqlx_migrations WHERE version = 74), \
             (SELECT checksum FROM _sqlx_migrations WHERE version = 75)",
    )
    .fetch_optional(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    // All three diverged v1.1.9 rows must be present; any NULL means this is
    // not the v1.1.9 -> main upgrade we recover, so no-op.
    let Some((Some(stored_73), Some(stored_74), Some(stored_75))) = row else {
        return Ok(());
    };

    // Strict match on all three v1.1.9 checksums. Partial matches fall
    // through to the normal migrator, which will surface them as
    // VersionMismatch and force operator attention - that case is not
    // the v1.1.9 -> main upgrade we know how to recover.
    if stored_73.as_slice() != V1_1_9_CHECKSUM_073
        || stored_74.as_slice() != V1_1_9_CHECKSUM_074
        || stored_75.as_slice() != V1_1_9_CHECKSUM_075
    {
        return Ok(());
    }

    tracing::warn!(
        event = "migration_release_1_1_9_divergence_repair",
        "Detected v1.1.9 -> v1.2.0 upgrade with diverged migration slots \
         73, 74, 75. Applying the schema changes introduced by main's 073 \
         (account_lockout), 074 (password_history), and 075 \
         (quarantine_period), then rewriting the _sqlx_migrations \
         checksums so the migrator can proceed. See issue #1277."
    );

    // 1. Apply main's 073: account lockout columns on users.
    sqlx::query(
        "ALTER TABLE users \
             ADD COLUMN IF NOT EXISTS failed_login_attempts INTEGER NOT NULL DEFAULT 0, \
             ADD COLUMN IF NOT EXISTS locked_until TIMESTAMP WITH TIME ZONE, \
             ADD COLUMN IF NOT EXISTS last_failed_login_at TIMESTAMP WITH TIME ZONE",
    )
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    // 2. Apply main's 074: password_history table.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS password_history ( \
             id            UUID PRIMARY KEY DEFAULT gen_random_uuid(), \
             user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE, \
             password_hash TEXT NOT NULL, \
             created_at    TIMESTAMP WITH TIME ZONE NOT NULL DEFAULT NOW() \
         )",
    )
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_password_history_user_id \
             ON password_history (user_id, created_at DESC)",
    )
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    // 3. Apply main's 075: quarantine_period workflow on artifacts.
    sqlx::query(
        "ALTER TABLE artifacts DROP CONSTRAINT IF EXISTS artifacts_quarantine_status_check",
    )
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    sqlx::query(
        "ALTER TABLE artifacts ADD CONSTRAINT artifacts_quarantine_status_check \
             CHECK (quarantine_status IN ('unscanned', 'clean', 'flagged', 'quarantined', 'released', 'rejected'))",
    )
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    sqlx::query("ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS quarantine_until TIMESTAMPTZ")
        .execute(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    // Migration 178's column. The enforcement paths write it with runtime queries
    // rather than the checked macros, so a repaired install missing this column
    // would fail at request time rather than at build time (#2912).
    sqlx::query("ALTER TABLE artifacts ADD COLUMN IF NOT EXISTS quarantine_reason TEXT")
        .execute(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_artifacts_quarantine_until \
             ON artifacts (quarantine_until) \
             WHERE quarantine_status = 'quarantined' AND quarantine_until IS NOT NULL",
    )
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;

    // 4. Rewrite the stored checksums to the current main file SHA-384s.
    use sha2::{Digest, Sha384};
    for (version, file) in [
        (73i64, include_str!("../migrations/073_account_lockout.sql")),
        (
            74i64,
            include_str!("../migrations/074_password_history.sql"),
        ),
        (
            75i64,
            include_str!("../migrations/075_quarantine_period.sql"),
        ),
    ] {
        let mut hasher = Sha384::new();
        hasher.update(file.as_bytes());
        let new_checksum = hasher.finalize().to_vec();
        sqlx::query("UPDATE _sqlx_migrations SET checksum = $1 WHERE version = $2")
            .bind(&new_checksum)
            .bind(version)
            .execute(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    }

    Ok(())
}

/// SHA-384 over a migration file's bytes, matching the checksum sqlx
/// records in `_sqlx_migrations.checksum`. Used to derive the detection
/// keys below directly from the embedded migration files, so they can
/// never drift out of sync with what the migrator computes.
fn migration_sha384(sql: &str) -> Vec<u8> {
    use sha2::{Digest, Sha384};
    let mut hasher = Sha384::new();
    hasher.update(sql.as_bytes());
    hasher.finalize().to_vec()
}

/// Application-specific key for the transaction-scoped advisory lock that
/// serializes `repair_release_1_5_x_divergence` across concurrent replica
/// boots. The high 32 bits are non-zero (ASCII `AK` = 0x414B, then issue
/// 2686 = 0x2686), which places the value above 2^32 and therefore outside
/// the range sqlx's own migrator lock uses (a `crc32(current_database())`
/// cast to `i64`, always < 2^32) - so the two locks can never collide.
const REPAIR_ADVISORY_LOCK_KEY: i64 = 0x414B_2686_0000_0001;

/// Repair a `_sqlx_migrations` ledger left by an in-place upgrade from
/// `release/1.5.x` (v1.5.7 / v1.5.8) into `main` (1.6.0). See issue #2686.
///
/// The `#2504` cross-repository storage-key index landed at different slot
/// numbers on the two branches:
///
/// | file                                  | release/1.5.x | main |
/// |---------------------------------------|:-------------:|:----:|
/// | `artifacts_storage_key_index.sql`     |      154      | 157  |
/// | `maven_flat_object_attribution.sql`   |   155 (v1.5.8)| 163  |
///
/// `main` uses slots 154/155/156 for entirely different migrations
/// (`webhook_deliveries_claim`, `projects`, `upstream_feed_state`). A
/// v1.5.7 database therefore has version 154 applied carrying the
/// *storage_key_index* checksum; when it boots a `main` build,
/// `sqlx migrate run` compares that stored checksum against main's 154
/// file (`webhook_deliveries_claim`) and aborts with
/// `Migration(VersionMismatch(154))` before applying anything.
///
/// The `release/1.5.x` 154 file is byte-identical to main's 157 file (and
/// v1.5.8's 155 file is byte-identical to main's 163 file), verified by
/// re-hashing every tagged release, so the stored rows already carry the
/// checksums main expects at 157/163. The repair is therefore a pure
/// *renumber* of the applied ledger rows -- no checksum rewrite is needed:
///
///   * `UPDATE _sqlx_migrations SET version = 157 WHERE version = 154`
///     (always, the v1.5.7 signature), and
///   * `UPDATE _sqlx_migrations SET version = 163 WHERE version = 155`
///     (only when 155 is applied with the v1.5.8 maven-flat checksum).
///
/// After the renumber the migrator runs and reconciles the rest of the
/// chain differently per source version:
///   * v1.5.7 (only 154 renumbered): slots 154/155/156 AND 163
///     (`maven_flat_object_attribution`) are all absent, so the migrator
///     applies each of them fresh and skips only 157 (`storage_key_index`,
///     now present under its renumbered row).
///   * v1.5.8 (154 and 155 renumbered): slots 154/155/156 are absent and
///     applied fresh, while BOTH 157 and 163 are already present under
///     their renumbered rows and are skipped.
///
/// Either way, startup then completes.
///
/// The detection key is the stored *storage_key_index* checksum at slot
/// 154, so this function is a strict no-op on:
///   * fresh installs (table missing),
///   * databases already on `main`/1.6.0 (154 carries the
///     `webhook_deliveries_claim` checksum, or is absent),
///   * any ledger whose 154 checksum is neither of those.
///
/// It also refuses to renumber onto an occupied slot (156/157 already
/// present, or 163 present for the v1.5.8 branch), and -- fail-closed --
/// refuses to renumber a row whose backing object does not actually exist
/// (`idx_artifacts_storage_key` for 154->157, `maven_flat_object_owner`
/// for 155->163), leaving such non-pristine or phantom ledgers for the
/// migrator to adjudicate rather than silently booting without the #2504
/// index.
///
/// The whole detect->decide->renumber body runs under a transaction-scoped
/// advisory lock, so concurrent replica boots serialize on the repair
/// explicitly rather than relying on `UPDATE` idempotence alone.
pub async fn repair_release_1_5_x_divergence(db: &PgPool) -> Result<()> {
    // Skip on fresh installs - no _sqlx_migrations table yet. `to_regclass`
    // resolves the unqualified name against the connection's search_path,
    // matching the production migrator and keeping the schema-isolated unit
    // tests in this module from picking up an unrelated table.
    let table_exists: bool =
        sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(db)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    if !table_exists {
        return Ok(());
    }

    // Everything from here on runs in one transaction. Take a transaction-
    // scoped advisory lock FIRST, then read the ledger, so two replicas
    // booting the upgrade at once cannot both observe the pre-repair state
    // and race the renumber. The lock (and any uncommitted work) is released
    // when the transaction ends, including on the early-return no-op paths.
    let mut tx = db
        .begin()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(REPAIR_ADVISORY_LOCK_KEY)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    // Read the stored checksums for the slots that diverged. This is a
    // FROM-less SELECT of scalar sub-queries, so it always returns exactly
    // one row; an absent migration row surfaces as SQL NULL, decoded into
    // `Option<Vec<u8>>` so it never fails to decode into `Vec<u8>` (which
    // would abort startup into a restart loop; cf. #2456).
    type ChecksumRow = (
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
        Option<Vec<u8>>,
    );
    let row: Option<ChecksumRow> = sqlx::query_as(
        "SELECT \
             (SELECT checksum FROM _sqlx_migrations WHERE version = 154), \
             (SELECT checksum FROM _sqlx_migrations WHERE version = 155), \
             (SELECT checksum FROM _sqlx_migrations WHERE version = 156), \
             (SELECT checksum FROM _sqlx_migrations WHERE version = 157), \
             (SELECT checksum FROM _sqlx_migrations WHERE version = 163)",
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    let Some((stored_154, stored_155, stored_156, stored_157, stored_163)) = row else {
        return Ok(());
    };

    // The v1.5.x signature: version 154 applied with the storage_key_index
    // checksum, which on main lives at 157. Any other 154 (absent, or main's
    // webhook_deliveries_claim) is not the upgrade path we recover.
    let storage_key_checksum = migration_sha384(include_str!(
        "../migrations/157_artifacts_storage_key_index.sql"
    ));
    let Some(stored_154) = stored_154 else {
        return Ok(());
    };
    if stored_154 != storage_key_checksum {
        return Ok(());
    }

    // Never renumber onto an occupied slot. A pristine v1.5.x ledger maxes
    // out at 154 (v1.5.7) or 155 (v1.5.8); if main's 156/157 are already
    // present this is not that ledger, so leave it for the migrator.
    if stored_156.is_some() || stored_157.is_some() {
        return Ok(());
    }

    // Distinguish v1.5.7 (max applied 154) from v1.5.8, which also applied
    // 155 (`maven_flat_object_attribution`, byte-identical to main's 163).
    let maven_flat_checksum = migration_sha384(include_str!(
        "../migrations/163_maven_flat_object_attribution.sql"
    ));
    let renumber_155 = match stored_155 {
        None => false,
        Some(ref c) if c.as_slice() == maven_flat_checksum.as_slice() => {
            // v1.5.8: 155 must map onto a free 163 slot.
            if stored_163.is_some() {
                return Ok(());
            }
            true
        }
        // 154 is the storage_key signature but 155 is some other content -
        // an unexpected ledger we do not know how to reconcile; no-op and
        // let the migrator surface it.
        Some(_) => return Ok(()),
    };

    // Fail-closed object guard: a checksum-matching ledger row is only worth
    // renumbering if the migration's object actually exists. If it is
    // missing (a phantom row), do NOT renumber - let the migrator fail
    // closed as it would pre-repair, rather than boot silently without the
    // #2504 index. The names are the exact objects created by 157/163.
    let storage_key_index_present: bool =
        sqlx::query_scalar("SELECT to_regclass('public.idx_artifacts_storage_key') IS NOT NULL")
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
    if !storage_key_index_present {
        return Ok(());
    }
    if renumber_155 {
        let maven_flat_table_present: bool =
            sqlx::query_scalar("SELECT to_regclass('public.maven_flat_object_owner') IS NOT NULL")
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
        if !maven_flat_table_present {
            return Ok(());
        }
    }

    // Renumber. The rows' checksums already match main's 157/163 files
    // (byte-identical), so only the version moves. Each UPDATE targets a
    // single primary-key row; capture the affected counts to prove exactly
    // one row moved per renumber and to record it in the audit log.
    let moved_154 = sqlx::query("UPDATE _sqlx_migrations SET version = 157 WHERE version = 154")
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .rows_affected();
    let moved_155 = if renumber_155 {
        sqlx::query("UPDATE _sqlx_migrations SET version = 163 WHERE version = 155")
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .rows_affected()
    } else {
        0
    };
    debug_assert_eq!(moved_154, 1, "exactly one row must move from 154 to 157");
    debug_assert_eq!(
        moved_155,
        u64::from(renumber_155),
        "155->163 must move exactly one row when and only when renumber_155"
    );

    tracing::warn!(
        event = "migration_release_1_5_x_divergence_repair",
        renumber_155,
        moved_154,
        moved_155,
        "Detected v1.5.7/v1.5.8 -> 1.6.0 upgrade with the storage_key_index \
         migration recorded at slot 154 (main uses 157). Renumbered the \
         applied _sqlx_migrations row(s) so main's fresh 154/155/156 apply \
         and 157/163 are skipped. See issue #2686."
    );

    tx.commit()
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

    Ok(())
}

/// `(migration version, index name)` for every `-- no-transaction`
/// `CREATE INDEX CONCURRENTLY` migration. [`repair_invalid_concurrent_indexes`]
/// checks each of these indexes before every migrator run.
///
/// A concurrent build that fails part-way (lock timeout behind a long
/// transaction, a deadlock, the pod killed mid-build) leaves an INVALID
/// index behind, and `CREATE INDEX CONCURRENTLY IF NOT EXISTS` skips that
/// leftover. If the build's migration is not yet recorded, the retry then
/// records success over an index the planner never uses (#4426). Before
/// #5993 the retry could also come from another replica that was already
/// inside the migrator, so the migration could be recorded with the index
/// still INVALID. A transactional `DROP INDEX IF EXISTS` migration placed
/// before the build does not help: it is recorded on the first boot and
/// never runs again. So the repair runs at startup, under the migration
/// lock, for every pair here.
///
/// Add a pair whenever a new concurrent index migration lands (a unit test
/// enforces it).
pub const CONCURRENT_INDEX_MIGRATIONS: &[(i64, &str)] = &[
    (230, "idx_artifacts_origin_upstream_url"),
    (266, "idx_artifacts_download_holds_quarantine"),
    (272, "idx_proxy_cache_download_holds"),
    (274, "idx_scan_results_dedup_local"),
    (281, "idx_proxy_dl_stats_repo_path"),
    (283, "idx_proxy_dl_stats_ip"),
    (297, "idx_proxy_dl_stats_checksum"),
    (313, "idx_download_stats_downloaded_at"),
    (315, "idx_proxy_dl_stats_downloaded_at"),
    (335, "idx_mcp_introspection_jobs_snapshot"),
    (336, "idx_mcp_version_tombstones_name_ci"),
    (341, "idx_sync_tasks_artifact_id"),
    (417, "idx_webhook_deliveries_pending_by_webhook"),
    (428, "idx_artifacts_index_pending"),
    (447, "idx_builds_name_owner_created"),
    (457, "idx_sso_sessions_expires_at"),
    (467, "idx_artifacts_repo_size_id"),
    (468, "idx_artifacts_repo_created_id"),
    (478, "idx_proxy_cache_placeholders"),
    (484, "idx_scan_results_source_scan_id"),
    (485, "idx_cve_history_scan_result_id"),
    (513, "idx_mbr_repo_blob_mf"),
    (514, "idx_mbr_repo_manifest"),
    (515, "idx_oci_tags_repo_manifest"),
    (516, "idx_oci_manifest_refs_repo_child"),
];

/// The index names from `table` whose migration version is not in
/// `applied`. An INVALID index for one of these is an interrupted build
/// that the migrator is about to retry, so the repair drops it and lets the
/// migration build it again.
pub fn unapplied_concurrent_indexes<'a>(
    table: &'a [(i64, &'a str)],
    applied: &[i64],
) -> Vec<&'a str> {
    table
        .iter()
        .filter(|(version, _)| !applied.contains(version))
        .map(|(_, name)| *name)
        .collect()
}

/// What [`repair_invalid_concurrent_indexes`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ConcurrentIndexRepair {
    /// INVALID indexes of unrecorded migrations, dropped so the migrator's
    /// retry builds them from scratch.
    pub dropped: Vec<String>,
    /// INVALID indexes of recorded migrations, rebuilt in place with
    /// `REINDEX INDEX CONCURRENTLY` (#5993).
    pub rebuilt: Vec<String>,
    /// INVALID indexes of recorded migrations whose rebuild failed (e.g. a
    /// lock timeout behind a long transaction of a pod still serving the old
    /// version). Not fatal: the index was already unused, and the next start
    /// retries.
    pub failed: Vec<String>,
}

impl ConcurrentIndexRepair {
    pub fn is_empty(&self) -> bool {
        self.dropped.is_empty() && self.rebuilt.is_empty() && self.failed.is_empty()
    }
}

/// Repair INVALID indexes left by interrupted `CREATE INDEX CONCURRENTLY`
/// migrations (see [`CONCURRENT_INDEX_MIGRATIONS`]).
///
/// - Migration not recorded yet: `DROP INDEX CONCURRENTLY`, so the migrator's
///   retry builds the index instead of skipping it (#4426).
/// - Migration already recorded: `REINDEX INDEX CONCURRENTLY`, which builds a
///   valid copy and swaps it in, so the index never goes missing (#5993).
///   A failed rebuild is logged and reported in `failed`, not returned as an
///   error: the index was INVALID (unused) before, so serving without it is
///   no worse, and failing startup would stall a rolling upgrade behind old
///   pods' transactions. The next start retries. A failed drop stays fatal,
///   since the migrator would otherwise record success over the INVALID
///   index (#4426).
///
/// Valid and missing indexes are left alone, so this is a catalogue-only
/// no-op on fresh and healthy databases. Neither statement blocks writers on
/// the table. An index whose build is in progress in another session
/// (`pg_stat_progress_create_index`) is skipped.
///
/// The caller must hold the migration lock ([`run_startup_migrations`]
/// does): a build running inside another replica's migrator also shows
/// `indisvalid = false`, and only the lock rules that out.
pub async fn repair_invalid_concurrent_indexes(
    conn: &mut sqlx::PgConnection,
) -> Result<ConcurrentIndexRepair> {
    let table_exists: bool =
        sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(&mut *conn)
            .await
            .map_err(db_err)?;
    if !table_exists {
        return Ok(ConcurrentIndexRepair::default());
    }
    let applied: Vec<i64> =
        sqlx::query_scalar("SELECT version FROM _sqlx_migrations WHERE success")
            .fetch_all(&mut *conn)
            .await
            .map_err(db_err)?;
    let unapplied = unapplied_concurrent_indexes(CONCURRENT_INDEX_MIGRATIONS, &applied);

    let mut report = ConcurrentIndexRepair::default();
    for (_, name) in CONCURRENT_INDEX_MIGRATIONS {
        // `to_regclass` resolves against the connection's search_path, like
        // the migrator itself; NULL (no such index) matches no row.
        let state: Option<(bool, bool)> = sqlx::query_as(
            "SELECT i.indisvalid, \
                    EXISTS (SELECT 1 FROM pg_stat_progress_create_index p \
                            WHERE p.datid = (SELECT oid FROM pg_database \
                                             WHERE datname = current_database()) \
                              AND p.index_relid = i.indexrelid) \
             FROM pg_index i WHERE i.indexrelid = to_regclass($1)",
        )
        .bind(name)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db_err)?;
        let Some((valid, building)) = state else {
            continue;
        };
        if valid {
            continue;
        }
        if building {
            tracing::warn!(
                index = name,
                "INVALID index is being built by another session; leaving it alone"
            );
            continue;
        }
        // `name` is a compile-time constant from CONCURRENT_INDEX_MIGRATIONS
        // (plain lowercase identifiers, pinned by a unit test).
        if unapplied.contains(name) {
            exec_ddl(
                conn,
                &format!("DROP INDEX CONCURRENTLY IF EXISTS \"{name}\""),
            )
            .await?;
            report.dropped.push(name.to_string());
        } else {
            // Each statement runs in autocommit, so a failure leaves no
            // aborted transaction behind on this session.
            match rebuild_in_place(conn, name).await {
                Ok(()) => report.rebuilt.push(name.to_string()),
                Err(e) => {
                    tracing::warn!(
                        index = name,
                        error = %e,
                        "Could not rebuild INVALID index; continuing without it, \
                         the next start retries. See issue #5993."
                    );
                    report.failed.push(name.to_string());
                }
            }
        }
    }
    if !report.dropped.is_empty() {
        tracing::warn!(
            indexes = ?report.dropped,
            "Dropped INVALID index(es) left by an interrupted concurrent index \
             migration; the migrator will rebuild them. See issue #4426."
        );
    }
    if !report.rebuilt.is_empty() {
        tracing::warn!(
            indexes = ?report.rebuilt,
            "Rebuilt INVALID index(es) whose concurrent index migration was \
             recorded as applied. See issue #5993."
        );
    }
    Ok(report)
}

/// Drop the `_ccnew` leftovers of an earlier interrupted rebuild of `name`,
/// then `REINDEX INDEX CONCURRENTLY` it.
async fn rebuild_in_place(conn: &mut sqlx::PgConnection, name: &str) -> Result<()> {
    for leftover in reindex_leftovers(conn, name).await? {
        exec_ddl(
            conn,
            &format!("DROP INDEX CONCURRENTLY IF EXISTS \"{leftover}\""),
        )
        .await?;
    }
    exec_ddl(conn, &format!("REINDEX INDEX CONCURRENTLY \"{name}\"")).await
}

/// INVALID `<name>_ccnew[N]` indexes on the same table as `name`: what a
/// `REINDEX INDEX CONCURRENTLY` interrupted on an earlier boot leaves behind.
/// Only names of exactly that shape are returned, so they are safe to quote.
async fn reindex_leftovers(conn: &mut sqlx::PgConnection, name: &str) -> Result<Vec<String>> {
    let candidates: Vec<String> = sqlx::query_scalar(
        "SELECT c.relname::text FROM pg_index i \
         JOIN pg_class c ON c.oid = i.indexrelid \
         WHERE NOT i.indisvalid \
           AND c.relnamespace = (SELECT relnamespace FROM pg_class WHERE oid = to_regclass($1)) \
           AND i.indrelid = (SELECT indrelid FROM pg_index WHERE indexrelid = to_regclass($1))",
    )
    .bind(name)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let prefix = format!("{name}_ccnew");
    Ok(candidates
        .into_iter()
        .filter(|c| {
            c.strip_prefix(&prefix)
                .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_digit()))
        })
        .collect())
}

async fn exec_ddl(conn: &mut sqlx::PgConnection, sql: &str) -> Result<()> {
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    Ok(())
}

fn db_err(e: sqlx::Error) -> AppError {
    AppError::Database(e.to_string())
}

/// The session advisory-lock key sqlx's migrator takes for `database_name`
/// (`sqlx-postgres` `migrate.rs::generate_lock_id`: a constant times the
/// CRC-32/ISO-HDLC of the name). Using the same key keeps the startup
/// migrator mutually exclusive with `sqlx migrate run` from the CLI.
pub fn sqlx_migrator_lock_id(database_name: &str) -> i64 {
    0x3d32ad9e * i64::from(crc32_iso_hdlc(database_name.as_bytes()))
}

fn crc32_iso_hdlc(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// How often a replica waiting for the migration lock tries again.
const MIGRATION_LOCK_POLL: std::time::Duration = std::time::Duration::from_millis(500);

/// Run `migrator` the way a replica does at startup: take the migration
/// lock, repair INVALID concurrent indexes, apply pending migrations, and
/// release the lock.
///
/// The lock is sqlx's own key ([`sqlx_migrator_lock_id`]), but it is taken
/// by polling `pg_try_advisory_lock` instead of a blocking
/// `pg_advisory_lock` (#5993). A session blocked in `pg_advisory_lock` is a
/// running statement with a snapshot, and `CREATE INDEX CONCURRENTLY` in
/// the lock holder waits for every such snapshot to finish, while the
/// blocked session waits for the holder: PostgreSQL detects the cycle and
/// aborts one side with `deadlock detected`. When the build is the side it
/// aborts, the index is left INVALID. Between polls a waiting replica runs
/// no statement and holds no snapshot, so the build never waits on it.
///
/// The repair runs under the same lock hold as the migrator, so no other
/// replica can start or interrupt a build between the check and the run.
pub async fn run_startup_migrations(
    conn: &mut sqlx::PgConnection,
    migrator: &sqlx::migrate::Migrator,
) -> Result<()> {
    let database: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&mut *conn)
        .await
        .map_err(db_err)?;
    let lock_id = sqlx_migrator_lock_id(&database);

    let started = std::time::Instant::now();
    let mut last_log: Option<std::time::Instant> = None;
    loop {
        let acquired: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)")
            .bind(lock_id)
            .fetch_one(&mut *conn)
            .await
            .map_err(db_err)?;
        if acquired {
            break;
        }
        if last_log.is_none_or(|t| t.elapsed() >= std::time::Duration::from_secs(30)) {
            tracing::info!(
                waited_secs = started.elapsed().as_secs(),
                "Another process is running database migrations; waiting for it to finish"
            );
            last_log = Some(std::time::Instant::now());
        }
        tokio::time::sleep(MIGRATION_LOCK_POLL).await;
    }

    let outcome = migrate_locked(conn, migrator).await;
    let unlocked = sqlx::query_scalar::<_, bool>("SELECT pg_advisory_unlock($1)")
        .bind(lock_id)
        .fetch_one(&mut *conn)
        .await;
    outcome?;
    unlocked.map_err(db_err)?;
    Ok(())
}

async fn migrate_locked(
    conn: &mut sqlx::PgConnection,
    migrator: &sqlx::migrate::Migrator,
) -> Result<()> {
    if is_fresh_database(conn).await? {
        // #5656: on an empty database the migrations' `DROP ... IF EXISTS`
        // statements each send a `... does not exist, skipping` NOTICE and
        // the data repairs report "0 rows", which sqlx logged at INFO: about
        // 50 lines of every fresh install's log that say nothing. Warnings
        // and errors still come through. Upgrades keep their notices (what a
        // repair changed). The session is closed after migrating
        // (`db::with_migration_session`), so the setting never reaches a
        // pooled connection.
        sqlx::query("SET client_min_messages = warning")
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
    }
    repair_invalid_concurrent_indexes(conn).await?;
    // The same migration set without sqlx's own (blocking) lock: this
    // session already holds it.
    let unlocked = sqlx::migrate::Migrator {
        migrations: std::borrow::Cow::Owned(migrator.migrations.to_vec()),
        // MIGRATIONS_IGNORE_MISSING (#5920), decided under the lock.
        ignore_missing: migrator.ignore_missing
            || crate::migration_compat::ignore_missing_for(conn, migrator).await?,
        locking: false,
        no_tx: migrator.no_tx,
        table_name: migrator.table_name.clone(),
        create_schemas: migrator.create_schemas.clone(),
    };
    unlocked.run_direct(None, conn, false).await?;
    Ok(())
}

/// No migration has ever been recorded: a fresh install (#5656).
async fn is_fresh_database(conn: &mut sqlx::PgConnection) -> Result<bool> {
    let has_ledger: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
        .fetch_one(&mut *conn)
        .await
        .map_err(db_err)?;
    if !has_ledger {
        return Ok(true);
    }
    let any_applied: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations)")
        .fetch_one(&mut *conn)
        .await
        .map_err(db_err)?;
    Ok(!any_applied)
}

/// The `_sqlx_migrations` ledger repairs. They run on every start, with
/// `SKIP_MIGRATIONS=true` too, so migrations applied out of band still find
/// a ledger they can move on from (#2686). Each is a no-op on a healthy or
/// fresh database.
pub async fn repair_migration_ledger(db: &PgPool) -> Result<()> {
    repair_legacy_073_checksum(db).await?;
    repair_release_1_1_9_divergence(db).await?;
    repair_release_1_5_x_divergence(db).await?;
    Ok(())
}

/// Repair the ledger, then apply every pending migration in
/// [`crate::MIGRATOR`] under the migration lock ([`run_startup_migrations`],
/// so `MIGRATIONS_IGNORE_MISSING` is decided the same way). Used by server
/// startup and by `artifact-keeper db-migrate`.
///
/// Some migrations (a `CREATE INDEX` on a populated `artifacts` table, a
/// backfill `UPDATE`) outlast the per-query `statement_timeout` operators
/// often set as an app-query safeguard (10 s on many AWS RDS tunings).
/// [`crate::db::with_migration_session`] raises the timeouts on a connection
/// that is closed afterwards instead of going back to the pool, so they never
/// reach normal app queries (#6319).
pub async fn apply_schema_migrations(db: &PgPool) -> Result<()> {
    repair_migration_ledger(db).await?;
    crate::db::with_migration_session(db, |conn| {
        Box::pin(async move { run_startup_migrations(conn, &crate::MIGRATOR).await })
    })
    .await
}

/// The schema step of server startup. Without `skip_migrations` it applies
/// every pending migration ([`apply_schema_migrations`]). With it
/// (`SKIP_MIGRATIONS=true`, migrations run out of band, e.g. by
/// `artifact-keeper db-migrate` in a pre-upgrade Job) it repairs the ledger
/// and applies nothing, but refuses to start when this binary embeds a
/// migration the database has not applied (#6591). A ledger ahead of the
/// binary, the rollback case, starts.
pub async fn prepare_schema(db: &PgPool, skip_migrations: bool) -> Result<()> {
    if skip_migrations {
        repair_migration_ledger(db).await?;
        crate::migration_compat::require_embedded_applied(db, &crate::MIGRATOR).await?;
        tracing::info!("SKIP_MIGRATIONS=true, skipping automatic database migrations");
    } else {
        tracing::info!("Running database migrations...");
        apply_schema_migrations(db).await?;
        tracing::info!("Database migrations complete");
    }
    Ok(())
}

#[cfg(ak_test_shard = "services-2")]
#[cfg(test)]
mod tests {
    use super::*;

    /// The hard-coded v1.1.9 checksums must match the SHA-384 of the
    /// release file content. This test ratchets the detection key so a
    /// typo in the byte array fails CI immediately rather than silently
    /// turning the upgrade path into a no-op for affected customers.
    ///
    /// Source of truth: the file content from the v1.1.9 git tag,
    /// reproduced verbatim here so the test runs without git access.
    #[test]
    fn v1_1_9_checksum_constants_match_release_files() {
        use sha2::{Digest, Sha384};

        // Verbatim contents of backend/migrations/073_download_tickets_cascade.sql at v1.1.9.
        let v1_1_9_073 = "-- Add ON DELETE CASCADE to download_tickets.user_id.\n--\n-- Migration 039 created the table with a plain `REFERENCES users(id)`, which\n-- defaults to `ON DELETE NO ACTION`. That meant deleting a user with\n-- outstanding (typically about-to-expire) tickets would fail with a foreign-key\n-- violation. Tickets are short-lived (30s TTL) and single-use, so cascading on\n-- delete is correct: the tickets become invalid the moment the user does.\n--\n-- We drop the old constraint by inspecting the system catalog rather than\n-- naming it explicitly, because Postgres auto-generates the constraint name\n-- (`download_tickets_user_id_fkey` is conventional but not guaranteed).\nDO $$\nDECLARE\n    fk_name text;\nBEGIN\n    SELECT con.conname INTO fk_name\n    FROM pg_constraint con\n    JOIN pg_class rel ON rel.oid = con.conrelid\n    JOIN pg_attribute att ON att.attrelid = con.conrelid AND att.attnum = ANY(con.conkey)\n    WHERE rel.relname = 'download_tickets'\n      AND att.attname = 'user_id'\n      AND con.contype = 'f';\n\n    IF fk_name IS NOT NULL THEN\n        EXECUTE format('ALTER TABLE download_tickets DROP CONSTRAINT %I', fk_name);\n    END IF;\nEND $$;\n\nALTER TABLE download_tickets\n    ADD CONSTRAINT download_tickets_user_id_fkey\n    FOREIGN KEY (user_id)\n    REFERENCES users(id)\n    ON DELETE CASCADE;\n";

        let mut h = Sha384::new();
        h.update(v1_1_9_073.as_bytes());
        let computed: Vec<u8> = h.finalize().to_vec();
        assert_eq!(
            computed.as_slice(),
            V1_1_9_CHECKSUM_073,
            "v1.1.9 checksum constant for migration 073 has drifted from the release file"
        );
    }

    /// Build a `PgPool` whose every connection pins `search_path` to the
    /// supplied isolation schema. Necessary because the production code
    /// uses `PgPool` (not a single `PgConnection`), and `SET search_path`
    /// alone is per-session - if the pool hands out two different
    /// underlying connections during the test, the second one would not
    /// see the schema. The schema-scoped `after_connect` hook applies
    /// the `SET` on every borrow so the test stays isolated regardless
    /// of which connection serves any given query.
    async fn schema_isolated_pool(url: &str, schema: &str) -> PgPool {
        use sqlx::postgres::PgPoolOptions;
        let schema = schema.to_string();
        PgPoolOptions::new()
            .max_connections(2)
            .after_connect(move |conn, _meta| {
                let schema = schema.clone();
                Box::pin(async move {
                    sqlx::query(sqlx::AssertSqlSafe(&*format!(
                        "SET search_path TO \"{schema}\""
                    )))
                    .execute(&mut *conn)
                    .await?;
                    Ok(())
                })
            })
            .connect(url)
            .await
            .expect("connect schema-isolated pool")
    }

    async fn create_isolation_schema(pool: &PgPool, schema: &str) {
        sqlx::query(sqlx::AssertSqlSafe(&*format!("CREATE SCHEMA \"{schema}\"")))
            .execute(pool)
            .await
            .expect("create schema");
    }

    async fn drop_isolation_schema(url: &str, schema: &str) {
        // Use a dedicated connection that does NOT pin the search_path
        // to the about-to-be-dropped schema, otherwise the DROP itself
        // fails on Postgres when the current search_path target is
        // missing.
        if let Ok(pool) = PgPool::connect(url).await {
            let _ = sqlx::query(sqlx::AssertSqlSafe(&*format!(
                "DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"
            )))
            .execute(&pool)
            .await;
        }
    }

    /// Create a fresh isolation schema (named `<prefix>_<uuid>`) and return a
    /// pool whose connections are pinned to it, together with the resolved
    /// `DATABASE_URL` and schema name (both needed for `drop_isolation_schema`
    /// cleanup). Returns `None` when `DATABASE_URL` is unset or the database
    /// is unreachable, so local `cargo test --lib` without a Postgres no-ops;
    /// under `AK_TESTS_REQUIRE_DB` either case fails loud instead (#4801).
    async fn setup_isolated_pool(prefix: &str) -> Option<(String, String, PgPool)> {
        let url = crate::testing::require_db_url()?;
        let bootstrap = crate::testing::on_connect_result(PgPool::connect(&url).await)?;
        let schema = format!("{prefix}_{}", uuid::Uuid::new_v4().simple());
        create_isolation_schema(&bootstrap, &schema).await;
        drop(bootstrap);
        let pool = schema_isolated_pool(&url, &schema).await;
        Some((url, schema, pool))
    }

    /// Stand up the `_sqlx_migrations` table in the same shape sqlx creates
    /// it, so the tests can seed migration rows the repair function inspects.
    async fn create_sqlx_migrations_table(pool: &PgPool) {
        sqlx::query(
            "CREATE TABLE _sqlx_migrations ( \
                 version BIGINT PRIMARY KEY, \
                 description TEXT NOT NULL, \
                 installed_on TIMESTAMPTZ NOT NULL DEFAULT NOW(), \
                 success BOOLEAN NOT NULL, \
                 checksum BYTEA NOT NULL, \
                 execution_time BIGINT NOT NULL \
             )",
        )
        .execute(pool)
        .await
        .expect("create _sqlx_migrations");
    }

    /// DB-backed regression test for the v1.1.9 -> main upgrade path.
    /// Requires `DATABASE_URL` (the CI coverage job sets this; local
    /// `cargo test --lib` skips silently when the var is missing).
    #[tokio::test]
    async fn repair_release_1_1_9_divergence_rewrites_checksums_and_applies_schema() {
        // Use a schema-isolated pool: install the repair scenario into
        // a fresh test schema so we don't disturb the migrator's
        // production state on shared CI databases.
        let Some((url, schema, pool)) = setup_isolated_pool("issue1277").await else {
            return;
        };

        // Minimal `users` and `artifacts` skeleton matching the columns
        // the repair function touches. Real installs always have these
        // tables from earlier migrations; we only need enough for the
        // ALTER TABLE / DROP CONSTRAINT statements to succeed.
        sqlx::query(
            "CREATE TABLE users ( \
                 id UUID PRIMARY KEY, \
                 username TEXT NOT NULL UNIQUE \
             )",
        )
        .execute(&pool)
        .await
        .expect("create users");
        sqlx::query(
            "CREATE TABLE artifacts ( \
                 id UUID PRIMARY KEY, \
                 quarantine_status TEXT NOT NULL DEFAULT 'unscanned', \
                 CONSTRAINT artifacts_quarantine_status_check \
                     CHECK (quarantine_status IN ('unscanned', 'clean', 'flagged')) \
             )",
        )
        .execute(&pool)
        .await
        .expect("create artifacts");

        // Stand up the _sqlx_migrations table, then seed the three rows
        // with the v1.1.9 checksums to simulate a freshly-upgraded customer.
        create_sqlx_migrations_table(&pool).await;
        for (version, label, checksum) in [
            (
                73i64,
                "download_tickets_cascade",
                V1_1_9_CHECKSUM_073.to_vec(),
            ),
            (74i64, "used_refresh_jtis", V1_1_9_CHECKSUM_074.to_vec()),
            (
                75i64,
                "flag_legacy_unverified_scans",
                V1_1_9_CHECKSUM_075.to_vec(),
            ),
        ] {
            sqlx::query(
                "INSERT INTO _sqlx_migrations \
                     (version, description, success, checksum, execution_time) \
                     VALUES ($1, $2, true, $3, 0)",
            )
            .bind(version)
            .bind(label)
            .bind(&checksum)
            .execute(&pool)
            .await
            .expect("seed _sqlx_migrations");
        }

        // Execute the repair.
        repair_release_1_1_9_divergence(&pool)
            .await
            .expect("repair must succeed");

        // 1. The lockout columns must now exist on users.
        let lockout_cols: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.columns \
             WHERE table_schema = current_schema() \
               AND table_name = 'users' \
               AND column_name IN ('failed_login_attempts', 'locked_until', 'last_failed_login_at')",
        )
        .fetch_one(&pool)
        .await
        .expect("count lockout columns");
        assert_eq!(
            lockout_cols, 3,
            "repair must add all three account-lockout columns"
        );

        // 2. The password_history table must exist.
        let ph_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
             WHERE table_schema = current_schema() AND table_name = 'password_history')",
        )
        .fetch_one(&pool)
        .await
        .expect("password_history exists check");
        assert!(ph_exists, "repair must create password_history table");

        // 3. The quarantine_status CHECK constraint must accept the
        //    new values, and the quarantine_until column must exist.
        sqlx::query(
            "INSERT INTO artifacts (id, quarantine_status) VALUES \
                ($1, 'quarantined'), ($2, 'released'), ($3, 'rejected')",
        )
        .bind(uuid::Uuid::new_v4())
        .bind(uuid::Uuid::new_v4())
        .bind(uuid::Uuid::new_v4())
        .execute(&pool)
        .await
        .expect("new quarantine values must be accepted by updated CHECK");

        let qu_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.columns \
             WHERE table_schema = current_schema() \
               AND table_name = 'artifacts' \
               AND column_name = 'quarantine_until')",
        )
        .fetch_one(&pool)
        .await
        .expect("quarantine_until exists check");
        assert!(qu_exists, "repair must add artifacts.quarantine_until");

        // 4. The stored checksums must now equal the current main
        //    SHA-384s (i.e. what sqlx::migrate will compute against
        //    the on-disk files), so the next `sqlx::migrate!().run()`
        //    no longer aborts with VersionMismatch.
        use sha2::{Digest, Sha384};
        for (version, file) in [
            (73i64, include_str!("../migrations/073_account_lockout.sql")),
            (
                74i64,
                include_str!("../migrations/074_password_history.sql"),
            ),
            (
                75i64,
                include_str!("../migrations/075_quarantine_period.sql"),
            ),
        ] {
            let mut h = Sha384::new();
            h.update(file.as_bytes());
            let expected: Vec<u8> = h.finalize().to_vec();
            let stored: Vec<u8> =
                sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = $1")
                    .bind(version)
                    .fetch_one(&pool)
                    .await
                    .expect("checksum read");
            assert_eq!(
                stored, expected,
                "checksum for migration {version} must be rewritten to the current file SHA-384"
            );
        }

        // 5. A second invocation must be a strict no-op (idempotency).
        repair_release_1_1_9_divergence(&pool)
            .await
            .expect("second invocation idempotent");

        // Cleanup: drop the isolation schema. Done outside any
        // assertion so it always runs; failures here are non-fatal.
        drop(pool);
        drop_isolation_schema(&url, &schema).await;
    }

    /// The repair must be a strict no-op when the stored checksums
    /// don't match v1.1.9 - e.g. on a fresh main install or on an
    /// install that already migrated past slot 75.
    #[tokio::test]
    async fn repair_release_1_1_9_divergence_no_op_when_checksums_differ() {
        let Some((url, schema, pool)) = setup_isolated_pool("issue1277_noop").await else {
            return;
        };

        // Seed _sqlx_migrations with NOT-v1.1.9 checksums (e.g. fresh
        // main install where rows 73-75 were applied from main's own
        // files). The function must not touch this DB.
        create_sqlx_migrations_table(&pool).await;

        let bogus_checksum = vec![0xaau8; 48];
        for version in [73i64, 74, 75] {
            sqlx::query(
                "INSERT INTO _sqlx_migrations \
                     (version, description, success, checksum, execution_time) \
                     VALUES ($1, 'irrelevant', true, $2, 0)",
            )
            .bind(version)
            .bind(&bogus_checksum)
            .execute(&pool)
            .await
            .expect("seed _sqlx_migrations");
        }

        repair_release_1_1_9_divergence(&pool)
            .await
            .expect("repair must succeed (as no-op)");

        // Verify nothing was rewritten.
        for version in [73i64, 74, 75] {
            let stored: Vec<u8> =
                sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = $1")
                    .bind(version)
                    .fetch_one(&pool)
                    .await
                    .expect("checksum read");
            assert_eq!(
                stored, bogus_checksum,
                "no-op path must leave checksum untouched for version {version}"
            );
        }

        // And the schema must not be touched - account-lockout columns
        // must not have been spuriously created (the `users` table
        // doesn't even exist in this scenario).
        let users_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
             WHERE table_schema = current_schema() AND table_name = 'users')",
        )
        .fetch_one(&pool)
        .await
        .expect("users exists check");
        assert!(!users_exists, "no-op path must not create the users table");

        drop(pool);
        drop_isolation_schema(&url, &schema).await;
    }

    /// The repair must be a strict no-op when the _sqlx_migrations
    /// table does not exist (fresh install).
    #[tokio::test]
    async fn repair_release_1_1_9_divergence_no_op_on_fresh_install() {
        let Some((url, schema, pool)) = setup_isolated_pool("issue1277_fresh").await else {
            return;
        };

        // No _sqlx_migrations table at all. The repair must early-return.
        repair_release_1_1_9_divergence(&pool)
            .await
            .expect("repair must succeed (as no-op) on fresh install");

        drop(pool);
        drop_isolation_schema(&url, &schema).await;
    }

    /// The repair must be a strict no-op when the `_sqlx_migrations` table
    /// exists but rows 73/74/75 are absent - the reporter's 1.1.0-rc.8 ->
    /// 1.2.0 case (#2456). The detection query is a FROM-less SELECT of
    /// three scalar sub-queries, so it always returns exactly one row whose
    /// columns are NULL when the rows are missing. Before the fix this NULL
    /// failed to decode into `Vec<u8>` ("unexpected null; try decoding as an
    /// `Option`") and aborted startup into a restart loop; after the fix the
    /// columns decode into `Option<Vec<u8>>` and the missing rows are treated
    /// as a clean no-op, leaving the schema untouched.
    #[tokio::test]
    async fn repair_release_1_1_9_divergence_no_op_when_rows_absent() {
        let Some((url, schema, pool)) = setup_isolated_pool("issue2456_absent").await else {
            return;
        };

        // Stand up the _sqlx_migrations table but seed NO rows for versions
        // 73/74/75. Seed a lower row (72) so the table is non-empty and
        // realistic for a pre-73 (1.1.0-rc.8) database.
        create_sqlx_migrations_table(&pool).await;
        sqlx::query(
            "INSERT INTO _sqlx_migrations \
                 (version, description, success, checksum, execution_time) \
                 VALUES (72, 'pre_v1_1_9_baseline', true, $1, 0)",
        )
        .bind(vec![0x11u8; 48])
        .execute(&pool)
        .await
        .expect("seed baseline row 72");

        // Must be a clean no-op (pre-fix: Err with the "unexpected null"
        // decode failure that aborted startup).
        repair_release_1_1_9_divergence(&pool)
            .await
            .expect("repair must be a no-op when rows 73/74/75 are absent");

        // Schema must be untouched: the repair's account-lockout columns and
        // password_history table must NOT have been created.
        let users_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
             WHERE table_schema = current_schema() AND table_name = 'users')",
        )
        .fetch_one(&pool)
        .await
        .expect("users exists check");
        assert!(
            !users_exists,
            "no-op path must not create the users table / lockout columns"
        );

        let ph_exists: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM information_schema.tables \
             WHERE table_schema = current_schema() AND table_name = 'password_history')",
        )
        .fetch_one(&pool)
        .await
        .expect("password_history exists check");
        assert!(
            !ph_exists,
            "no-op path must not create the password_history table"
        );

        drop(pool);
        drop_isolation_schema(&url, &schema).await;
    }

    // -----------------------------------------------------------------------
    // Issue #2686: release/1.5.x (v1.5.7 / v1.5.8) -> main (1.6.0) upgrade.
    // -----------------------------------------------------------------------

    /// SHA-384 of a migration file, mirroring what sqlx records.
    fn checksum_of(sql: &str) -> Vec<u8> {
        migration_sha384(sql)
    }

    fn storage_key_checksum() -> Vec<u8> {
        checksum_of(include_str!(
            "../migrations/157_artifacts_storage_key_index.sql"
        ))
    }

    fn webhook_checksum() -> Vec<u8> {
        checksum_of(include_str!(
            "../migrations/154_webhook_deliveries_claim.sql"
        ))
    }

    fn maven_flat_checksum() -> Vec<u8> {
        checksum_of(include_str!(
            "../migrations/163_maven_flat_object_attribution.sql"
        ))
    }

    /// Insert a synthetic applied-migration row.
    async fn seed_ledger_row(pool: &PgPool, version: i64, description: &str, checksum: &[u8]) {
        sqlx::query(
            "INSERT INTO _sqlx_migrations \
                 (version, description, success, checksum, execution_time) \
                 VALUES ($1, $2, true, $3, 0)",
        )
        .bind(version)
        .bind(description)
        .bind(checksum)
        .execute(pool)
        .await
        .expect("seed _sqlx_migrations row");
    }

    async fn ledger_checksum(pool: &PgPool, version: i64) -> Option<Vec<u8>> {
        sqlx::query_scalar("SELECT checksum FROM _sqlx_migrations WHERE version = $1")
            .bind(version)
            .fetch_optional(pool)
            .await
            .expect("read ledger checksum")
    }

    /// The detection keys must be distinct, else the repair could not tell a
    /// v1.5.7 ledger (154 = storage_key_index) from a main ledger (154 =
    /// webhook_deliveries_claim). Guards against someone pointing the
    /// `include_str!`s at the wrong files.
    #[test]
    fn detection_checksums_are_distinct_and_well_formed() {
        assert_eq!(storage_key_checksum().len(), 48, "SHA-384 is 48 bytes");
        assert_ne!(
            storage_key_checksum(),
            webhook_checksum(),
            "storage_key_index (rel 154 / main 157) must differ from webhook_deliveries_claim (main 154)"
        );
        assert_ne!(
            storage_key_checksum(),
            maven_flat_checksum(),
            "storage_key_index must differ from maven_flat_object_attribution"
        );
        // The storage_key_index file is the same content at both slots, so
        // its embedded text must actually be the index migration.
        assert!(
            include_str!("../migrations/157_artifacts_storage_key_index.sql")
                .contains("idx_artifacts_storage_key")
        );
    }

    // ---- helpers for the full-migrator regression test ------------------

    /// Rewrite the database (last path segment) of a Postgres URL.
    fn with_database(url: &str, db: &str) -> String {
        let (base, query) = match url.split_once('?') {
            Some((b, q)) => (b, Some(q)),
            None => (url, None),
        };
        let cut = base.rfind('/').expect("database url has a path segment");
        let mut out = format!("{}/{}", &base[..cut], db);
        if let Some(q) = query {
            out.push('?');
            out.push_str(q);
        }
        out
    }

    /// Create a throwaway database and return `(admin_url, db_name, pool)`.
    ///
    /// The full-migrator regression test cannot use the schema-isolated pool
    /// the other tests use: a couple of migrations hard-code the `public`
    /// schema, so the real `sqlx::migrate!` chain only replays cleanly in a
    /// dedicated database. Returns `None` when `DATABASE_URL` is unset or
    /// unreachable so `cargo test --lib` without a Postgres skips; under
    /// `AK_TESTS_REQUIRE_DB` either case fails loud instead (#4801).
    async fn setup_scratch_database(prefix: &str) -> Option<(String, String, PgPool)> {
        let url = crate::testing::require_db_url()?;
        let admin = crate::testing::on_connect_result(PgPool::connect(&url).await)?;
        let name = format!("{prefix}_{}", uuid::Uuid::new_v4().simple());
        crate::testing::on_connect_result(
            sqlx::query(sqlx::AssertSqlSafe(&*format!("CREATE DATABASE \"{name}\"")))
                .execute(&admin)
                .await,
        )?;
        admin.close().await;
        let pool =
            crate::testing::on_connect_result(PgPool::connect(&with_database(&url, &name)).await)?;
        Some((url, name, pool))
    }

    async fn drop_scratch_database(admin_url: &str, pool: PgPool, name: &str) {
        pool.close().await;
        if let Ok(admin) = PgPool::connect(admin_url).await {
            let _ = sqlx::query(sqlx::AssertSqlSafe(&*format!(
                "DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"
            )))
            .execute(&admin)
            .await;
            admin.close().await;
        }
    }

    /// Replay the real migrations with version <= `max_version` and record
    /// each as applied in `_sqlx_migrations`, reproducing a genuine
    /// intermediate schema/ledger without pulling in main's 154+ slots.
    async fn apply_migrations_through(pool: &PgPool, max_version: i64) {
        create_sqlx_migrations_table(pool).await;
        let migrator = sqlx::migrate!("./migrations");
        for m in migrator.iter() {
            if m.migration_type.is_down_migration() || m.version > max_version {
                continue;
            }
            sqlx::raw_sql(m.sql.clone())
                .execute(pool)
                .await
                .unwrap_or_else(|e| panic!("apply migration {}: {e}", m.version));
            seed_ledger_row(pool, m.version, m.description.as_ref(), m.checksum.as_ref()).await;
        }
    }

    /// Build a synthetic release/1.5.x scratch database: real migrations
    /// through 153, the storage_key_index object + ledger row at slot 154
    /// (release numbering), and -- when `v1_5_8` -- the
    /// maven_flat_object_owner object + ledger row at slot 155. Shared by
    /// the v1.5.7 and v1.5.8 real-migrator tests so neither copies the
    /// setup. `None` (skip) without `DATABASE_URL`.
    async fn setup_v1_5_x_state(prefix: &str, v1_5_8: bool) -> Option<(String, String, PgPool)> {
        let (admin_url, name, pool) = setup_scratch_database(prefix).await?;
        apply_migrations_through(&pool, 153).await;
        sqlx::raw_sql(include_str!(
            "../migrations/157_artifacts_storage_key_index.sql"
        ))
        .execute(&pool)
        .await
        .expect("apply storage_key_index object");
        seed_ledger_row(
            &pool,
            154,
            "artifacts_storage_key_index",
            &storage_key_checksum(),
        )
        .await;
        if v1_5_8 {
            sqlx::raw_sql(include_str!(
                "../migrations/163_maven_flat_object_attribution.sql"
            ))
            .execute(&pool)
            .await
            .expect("apply maven_flat_object_owner object");
            seed_ledger_row(
                &pool,
                155,
                "maven_flat_object_attribution",
                &maven_flat_checksum(),
            )
            .await;
        }
        Some((admin_url, name, pool))
    }

    /// The unrepaired ledger must abort the real migrator at slot 154.
    async fn assert_migrator_red_at_154(pool: &PgPool) {
        let mut migrator = sqlx::migrate!("./migrations");
        // This scratch database is unique to the test, so migration locking is
        // unnecessary. More importantly, sqlx 0.8.6 returns early on a
        // VersionMismatch without releasing its session advisory lock. A
        // later run through the pool can select another connection and block
        // forever waiting for the leaked lock.
        migrator.set_locking(false);
        let err = migrator
            .run(pool)
            .await
            .expect_err("unrepaired v1.5.x ledger must fail the migrator");
        match err {
            sqlx::migrate::MigrateError::VersionMismatch(v) => {
                assert_eq!(v, 154, "mismatch must be reported at the storage_key slot");
            }
            other => panic!("expected VersionMismatch(154), got {other:?}"),
        }
    }

    async fn assert_applied_success(pool: &PgPool, version: i64) {
        let success: bool =
            sqlx::query_scalar("SELECT success FROM _sqlx_migrations WHERE version = $1")
                .bind(version)
                .fetch_one(pool)
                .await
                .unwrap_or_else(|_| panic!("slot {version} must be applied"));
        assert!(success, "slot {version} must be recorded successful");
    }

    async fn installed_on(pool: &PgPool, version: i64) -> chrono::DateTime<chrono::Utc> {
        sqlx::query_scalar("SELECT installed_on FROM _sqlx_migrations WHERE version = $1")
            .bind(version)
            .fetch_one(pool)
            .await
            .unwrap_or_else(|_| panic!("slot {version} must exist"))
    }

    /// The core regression: a synthetic v1.5.7 ledger fails the real
    /// migrator with `VersionMismatch(154)` before the repair, and boots
    /// cleanly through the whole main chain after it. DB-backed; skips
    /// silently without `DATABASE_URL`.
    #[tokio::test]
    async fn v1_5_7_upgrade_red_then_green_through_real_migrator() {
        let Some((admin_url, name, pool)) = setup_v1_5_x_state("issue2686_157", false).await else {
            return;
        };

        // RED: the unrepaired ledger aborts the migrator at slot 154.
        assert_migrator_red_at_154(&pool).await;

        // Repair, and prove it is idempotent before the migrator runs: the
        // 154 row is renumbered to 157, and a second call is a no-op.
        repair_release_1_5_x_divergence(&pool)
            .await
            .expect("repair must succeed");
        repair_release_1_5_x_divergence(&pool)
            .await
            .expect("repair must be idempotent");
        assert!(
            ledger_checksum(&pool, 154).await.is_none(),
            "154 must be renumbered away"
        );
        assert_eq!(
            ledger_checksum(&pool, 157).await.as_deref(),
            Some(storage_key_checksum().as_slice()),
            "storage_key_index must now sit at slot 157"
        );
        assert!(
            ledger_checksum(&pool, 155).await.is_none()
                && ledger_checksum(&pool, 156).await.is_none()
                && ledger_checksum(&pool, 163).await.is_none(),
            "main's 155/156 and maven-flat 163 must not yet be applied"
        );

        // GREEN: the real migrator now completes the full main chain.
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrator must boot after repair");

        // End-state ledger: main's 154/155/156 applied fresh, 157 preserved,
        // and 163 (maven_flat) applied fresh for a v1.5.7 upgrade.
        for (version, checksum) in [
            (154i64, webhook_checksum()),
            (157i64, storage_key_checksum()),
            (163i64, maven_flat_checksum()),
        ] {
            assert_eq!(
                ledger_checksum(&pool, version).await.as_deref(),
                Some(checksum.as_slice()),
                "slot {version} must carry the expected main checksum"
            );
        }
        for version in [154i64, 155, 156, 157, 163, 168] {
            assert_applied_success(&pool, version).await;
        }

        // A repair on the now-main ledger (154 = webhook) is a no-op.
        let before = ledger_checksum(&pool, 154).await;
        repair_release_1_5_x_divergence(&pool)
            .await
            .expect("repair on 1.6.0 ledger must be a no-op");
        assert_eq!(
            before,
            ledger_checksum(&pool, 154).await,
            "no-op must not touch 154"
        );

        drop_scratch_database(&admin_url, pool, &name).await;
    }

    /// v1.5.8 also applied 155 (`maven_flat_object_attribution`), which on
    /// main lives at 163. The unrepaired ledger fails the real migrator at
    /// 154; after the repair renumbers 154->157 AND 155->163 the migrator
    /// boots the full chain, skipping 163 (already applied) and applying
    /// 168 fresh. DB-backed; skips silently without `DATABASE_URL`.
    #[tokio::test]
    async fn v1_5_8_upgrade_red_then_green_through_real_migrator() {
        let Some((admin_url, name, pool)) = setup_v1_5_x_state("issue2686_163", true).await else {
            return;
        };

        // RED: same VersionMismatch(154) - 154 is validated before 155.
        assert_migrator_red_at_154(&pool).await;

        repair_release_1_5_x_divergence(&pool)
            .await
            .expect("v1.5.8 repair must succeed");
        assert!(
            ledger_checksum(&pool, 154).await.is_none()
                && ledger_checksum(&pool, 155).await.is_none(),
            "both 154 and 155 must be renumbered away"
        );
        assert_eq!(
            ledger_checksum(&pool, 157).await.as_deref(),
            Some(storage_key_checksum().as_slice()),
            "154 must move to 157"
        );
        assert_eq!(
            ledger_checksum(&pool, 163).await.as_deref(),
            Some(maven_flat_checksum().as_slice()),
            "155 must move to 163"
        );

        // Record 163's install time to prove the migrator SKIPS it (does not
        // re-apply the renumbered row) during the GREEN run.
        let maven_installed_on = installed_on(&pool, 163).await;

        // GREEN: the real migrator completes the full main chain.
        sqlx::migrate!("./migrations")
            .run(&pool)
            .await
            .expect("migrator must boot after v1.5.8 repair");

        // 163 skipped: still the renumbered row, untouched install time.
        assert_eq!(
            ledger_checksum(&pool, 163).await.as_deref(),
            Some(maven_flat_checksum().as_slice()),
            "163 must remain the renumbered maven_flat row"
        );
        assert_eq!(
            installed_on(&pool, 163).await,
            maven_installed_on,
            "163 must be skipped (not re-applied) by the migrator"
        );
        // 168 (maven_flat_object_attribution_backend) applies fresh.
        for version in [154i64, 155, 156, 157, 163, 168] {
            assert_applied_success(&pool, version).await;
        }
        assert_eq!(
            ledger_checksum(&pool, 154).await.as_deref(),
            Some(webhook_checksum().as_slice()),
            "154 must now be main's webhook_deliveries_claim"
        );

        drop_scratch_database(&admin_url, pool, &name).await;
    }

    /// No-op when 154 already carries main's `webhook_deliveries_claim`
    /// checksum (a real 1.6.0 ledger) and when the table is absent (fresh).
    #[tokio::test]
    async fn v1_5_x_repair_no_op_on_main_and_fresh() {
        let Some((url, schema, pool)) = setup_isolated_pool("issue2686_noop").await else {
            return;
        };

        // Fresh install: no _sqlx_migrations table yet.
        repair_release_1_5_x_divergence(&pool)
            .await
            .expect("no-op on fresh install");

        // 1.6.0 ledger: 154 = webhook, 155 = projects. Must not be touched.
        create_sqlx_migrations_table(&pool).await;
        seed_ledger_row(&pool, 154, "webhook_deliveries_claim", &webhook_checksum()).await;
        let projects_checksum = checksum_of(include_str!("../migrations/155_projects.sql"));
        seed_ledger_row(&pool, 155, "projects", &projects_checksum).await;

        repair_release_1_5_x_divergence(&pool)
            .await
            .expect("no-op on 1.6.0 ledger");

        assert_eq!(
            ledger_checksum(&pool, 154).await.as_deref(),
            Some(webhook_checksum().as_slice()),
            "main's 154 must be left untouched"
        );
        assert!(
            ledger_checksum(&pool, 157).await.is_none(),
            "no spurious 157 row must be created"
        );

        drop(pool);
        drop_isolation_schema(&url, &schema).await;
    }

    /// No-op (zero rows changed) when a target slot is already occupied
    /// (156/157 present) or when 155 carries an unexpected checksum. These
    /// paths return before the object guard, so no objects are needed.
    #[tokio::test]
    async fn v1_5_x_repair_no_op_on_occupied_slot_and_unexpected_155() {
        let Some((url, schema, pool)) = setup_isolated_pool("issue2686_guard").await else {
            return;
        };
        create_sqlx_migrations_table(&pool).await;

        // (a) 154 = storage_key signature, but 157 is already occupied: not a
        //     pristine v1.5.x ledger, so leave it entirely alone.
        seed_ledger_row(
            &pool,
            154,
            "artifacts_storage_key_index",
            &storage_key_checksum(),
        )
        .await;
        seed_ledger_row(
            &pool,
            157,
            "artifacts_storage_key_index",
            &storage_key_checksum(),
        )
        .await;
        repair_release_1_5_x_divergence(&pool)
            .await
            .expect("no-op when 157 occupied");
        assert_eq!(
            ledger_checksum(&pool, 154).await.as_deref(),
            Some(storage_key_checksum().as_slice()),
            "154 must be untouched when 157 is occupied"
        );

        // (b) 154 = storage_key signature, but 155 is an unexpected checksum
        //     (neither absent nor maven_flat). Remove 157, add the bogus 155.
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 157")
            .execute(&pool)
            .await
            .expect("clear 157");
        let bogus = vec![0x5au8; 48];
        seed_ledger_row(&pool, 155, "something_else", &bogus).await;
        repair_release_1_5_x_divergence(&pool)
            .await
            .expect("no-op on unexpected 155");
        assert_eq!(
            ledger_checksum(&pool, 154).await.as_deref(),
            Some(storage_key_checksum().as_slice()),
            "154 must be untouched on unexpected 155"
        );
        assert_eq!(
            ledger_checksum(&pool, 155).await.as_deref(),
            Some(bogus.as_slice()),
            "the unexpected 155 row must be untouched"
        );
        assert!(
            ledger_checksum(&pool, 157).await.is_none(),
            "no renumber must have happened"
        );

        drop(pool);
        drop_isolation_schema(&url, &schema).await;
    }

    /// Fail-closed object guard: a 154 row carrying the storage_key_index
    /// checksum but with NO backing `idx_artifacts_storage_key` object (a
    /// phantom ledger) must NOT be renumbered - the migrator should still
    /// fail closed rather than boot without the #2504 index.
    ///
    /// This runs in an isolated *database* (not just a schema), because the
    /// object guard resolves `public.idx_artifacts_storage_key` and the
    /// shared CI Postgres already has every migration - including 157 - applied
    /// to `public` before the test suite runs. A schema-isolated pool would
    /// still see that real index and the guard would (correctly) proceed,
    /// making the assertion flap by environment. A fresh throwaway database
    /// has an empty `public`, so the index genuinely does not exist and the
    /// missing-object path is exercised deterministically. Seed the ledger by
    /// hand (a version-154 row with the storage_key checksum) WITHOUT creating
    /// the index object; skips silently without `DATABASE_URL`.
    #[tokio::test]
    async fn v1_5_x_repair_no_op_when_storage_key_index_missing() {
        let Some((admin_url, name, pool)) = setup_scratch_database("issue2686_phantom").await
        else {
            return;
        };
        create_sqlx_migrations_table(&pool).await;
        seed_ledger_row(
            &pool,
            154,
            "artifacts_storage_key_index",
            &storage_key_checksum(),
        )
        .await;

        repair_release_1_5_x_divergence(&pool)
            .await
            .expect("phantom-ledger repair must be a no-op");

        assert_eq!(
            ledger_checksum(&pool, 154).await.as_deref(),
            Some(storage_key_checksum().as_slice()),
            "154 must NOT be renumbered when the index object is missing"
        );
        assert!(
            ledger_checksum(&pool, 157).await.is_none(),
            "no 157 row must be created for a phantom ledger"
        );

        drop_scratch_database(&admin_url, pool, &name).await;
    }

    // ---- #4426: invalid leftovers of concurrent index migrations ----------

    #[test]
    fn unapplied_concurrent_indexes_skips_recorded_migrations() {
        let table: &[(i64, &str)] = &[(266, "idx_a"), (274, "idx_b")];
        assert_eq!(
            unapplied_concurrent_indexes(table, &[]),
            vec!["idx_a", "idx_b"]
        );
        assert_eq!(unapplied_concurrent_indexes(table, &[266]), vec!["idx_b"]);
        assert!(unapplied_concurrent_indexes(table, &[266, 274, 275]).is_empty());
        assert!(unapplied_concurrent_indexes(&[], &[1]).is_empty());
    }

    /// Every registered pair names a real `-- no-transaction` migration that
    /// builds exactly that index concurrently, and the name is a plain
    /// identifier (it is interpolated into the DROP).
    #[test]
    fn concurrent_index_migrations_table_matches_the_migration_files() {
        let migrator = sqlx::migrate!("./migrations");
        for (version, name) in CONCURRENT_INDEX_MIGRATIONS {
            assert!(
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_'),
                "{name} must be a plain identifier"
            );
            let m = migrator
                .iter()
                .find(|m| m.version == *version)
                .unwrap_or_else(|| panic!("migration {version} must exist"));
            assert!(m.sql.as_str().starts_with("-- no-transaction"), "{version}");
            assert!(
                m.sql
                    .as_str()
                    .contains(&format!("CREATE INDEX CONCURRENTLY IF NOT EXISTS {name}")),
                "migration {version} must build {name} concurrently"
            );
        }
    }

    /// The reverse direction (#4539, #5993): every `-- no-transaction`
    /// `CREATE INDEX CONCURRENTLY` migration is registered in
    /// [`CONCURRENT_INDEX_MIGRATIONS`] under the index it builds, so a new
    /// concurrent index cannot land without the interrupted-build repair.
    #[test]
    fn every_concurrent_index_migration_is_registered() {
        let migrator = sqlx::migrate!("./migrations");
        const OPENER: &str = "CREATE INDEX CONCURRENTLY IF NOT EXISTS ";
        for m in migrator.iter() {
            let sql = m.sql.as_str();
            if !sql.starts_with("-- no-transaction") || !sql.contains("CREATE INDEX CONCURRENTLY") {
                continue;
            }
            let name: String = sql
                .split(OPENER)
                .nth(1)
                .unwrap_or_else(|| panic!("migration {} must use `{OPENER}<name>`", m.version))
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            assert!(
                CONCURRENT_INDEX_MIGRATIONS.contains(&(m.version, name.as_str())),
                "migration {} builds {name} concurrently but ({}, \"{name}\") is missing \
                 from CONCURRENT_INDEX_MIGRATIONS",
                m.version,
                m.version
            );
        }
    }

    async fn index_validity(pool: &PgPool, name: &str) -> Option<bool> {
        sqlx::query_scalar("SELECT indisvalid FROM pg_index WHERE indexrelid = to_regclass($1)")
            .bind(name)
            .fetch_optional(pool)
            .await
            .expect("pg_index")
    }

    /// #7346: the repository-scoped OCI lookups have an index that leads with
    /// `repository_id`, on the key columns those queries filter and sort by.
    #[tokio::test]
    async fn oci_edge_tables_have_repository_leading_indexes_7346() {
        let Some(pool) = crate::api::handlers::test_db_helpers::try_pool().await else {
            return;
        };
        for (name, table, columns) in [
            (
                "idx_mbr_repo_blob_mf",
                "manifest_blob_refs",
                "repository_id,blob_digest,manifest_digest",
            ),
            (
                "idx_mbr_repo_manifest",
                "manifest_blob_refs",
                "repository_id,manifest_digest",
            ),
            (
                "idx_oci_tags_repo_manifest",
                "oci_tags",
                "repository_id,manifest_digest",
            ),
            (
                "idx_oci_manifest_refs_repo_child",
                "oci_manifest_refs",
                "repository_id,child_digest",
            ),
        ] {
            let index: Option<(String, String, bool)> = sqlx::query_as(
                "SELECT i.indrelid::regclass::text, \
                        (SELECT string_agg(a.attname::text, ',' ORDER BY a.attnum) \
                         FROM pg_attribute a WHERE a.attrelid = i.indexrelid), \
                        i.indisvalid \
                 FROM pg_index i WHERE i.indexrelid = to_regclass($1)",
            )
            .bind(name)
            .fetch_optional(&pool)
            .await
            .expect("index lookup");
            assert_eq!(
                index,
                Some((table.to_string(), columns.to_string(), true)),
                "{name}"
            );
        }
    }

    async fn mark_index_invalid(pool: &PgPool, name: &str) {
        // Stand-in for an interrupted CREATE INDEX CONCURRENTLY, which cannot
        // be interrupted deterministically from a test. Needs superuser, as
        // the CI and local test roles are.
        sqlx::query("UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass($1)")
            .bind(name)
            .execute(pool)
            .await
            .expect("mark index invalid");
    }

    /// #4426: a concurrent build interrupted after 273 was recorded leaves an
    /// INVALID `idx_scan_results_dedup_local` and no 274 row. The repair
    /// drops it, the real migrator then rebuilds a VALID index and drops the
    /// old one. Once 274 is recorded the repair leaves the index alone.
    #[tokio::test]
    async fn invalid_concurrent_index_leftover_is_rebuilt_on_retry() {
        let Some((admin_url, db, pool)) = setup_scratch_database("issue4426_cic").await else {
            return;
        };
        let mut migrator = sqlx::migrate!("./migrations");
        migrator.set_locking(false);
        migrator
            .run_to(273, &pool)
            .await
            .expect("migrate through 273");
        sqlx::raw_sql(include_str!(
            "../migrations/274_scan_results_dedup_local_index.sql"
        ))
        .execute(&pool)
        .await
        .expect("build index");
        mark_index_invalid(&pool, "idx_scan_results_dedup_local").await;

        let mut conn = pool.acquire().await.expect("conn");
        let report = repair_invalid_concurrent_indexes(&mut conn)
            .await
            .expect("repair");
        assert_eq!(
            report,
            ConcurrentIndexRepair {
                dropped: vec!["idx_scan_results_dedup_local".to_string()],
                rebuilt: vec![],
                failed: vec![],
            }
        );
        assert_eq!(
            index_validity(&pool, "idx_scan_results_dedup_local").await,
            None
        );

        migrator.run(&mut *conn).await.expect("migrator retry");
        assert_eq!(
            index_validity(&pool, "idx_scan_results_dedup_local").await,
            Some(true),
            "the retry must build a valid index"
        );
        assert_eq!(
            index_validity(&pool, "idx_scan_results_dedup").await,
            None,
            "the old index is dropped only after the new one is valid"
        );

        // 274 is recorded now: an INVALID index is rebuilt in place rather
        // than dropped, so it never goes missing (#5993).
        mark_index_invalid(&pool, "idx_scan_results_dedup_local").await;
        let report = repair_invalid_concurrent_indexes(&mut conn)
            .await
            .expect("repair recorded");
        assert_eq!(
            report.rebuilt,
            vec!["idx_scan_results_dedup_local".to_string()]
        );
        assert!(report.dropped.is_empty());
        assert_eq!(
            index_validity(&pool, "idx_scan_results_dedup_local").await,
            Some(true)
        );
        drop(conn);
        drop_scratch_database(&admin_url, pool, &db).await;
    }

    /// Fresh install (no ledger) and a healthy ledger are no-ops.
    #[tokio::test]
    async fn invalid_concurrent_index_repair_no_op_on_fresh_install() {
        let Some((url, schema, pool)) = setup_isolated_pool("issue4426_noop").await else {
            return;
        };
        let mut conn = pool.acquire().await.expect("conn");
        assert!(repair_invalid_concurrent_indexes(&mut conn)
            .await
            .expect("fresh")
            .is_empty());
        drop(conn);
        create_sqlx_migrations_table(&pool).await;
        let mut conn = pool.acquire().await.expect("conn");
        assert!(repair_invalid_concurrent_indexes(&mut conn)
            .await
            .expect("empty ledger, no index")
            .is_empty());
        drop(conn);
        drop(pool);
        drop_isolation_schema(&url, &schema).await;
    }

    // ---- #5993: multi-replica first boot ---------------------------------

    /// The key is sqlx's: CRC-32/ISO-HDLC check value, and the formula from
    /// `sqlx-postgres` `generate_lock_id`.
    #[test]
    fn migrator_lock_id_matches_sqlx() {
        assert_eq!(crc32_iso_hdlc(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_iso_hdlc(b""), 0);
        assert_eq!(
            sqlx_migrator_lock_id("artifact_registry"),
            0x3d32ad9e * i64::from(crc32_iso_hdlc(b"artifact_registry"))
        );
    }

    /// The names of every INVALID index in the database.
    async fn invalid_indexes(pool: &PgPool) -> Vec<String> {
        sqlx::query_scalar(
            "SELECT c.relname::text FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid \
             WHERE NOT i.indisvalid ORDER BY 1",
        )
        .fetch_all(pool)
        .await
        .expect("pg_index")
    }

    async fn index_oid(pool: &PgPool, name: &str) -> Option<i64> {
        sqlx::query_scalar("SELECT to_regclass($1)::oid::bigint")
            .bind(name)
            .fetch_one(pool)
            .await
            .expect("to_regclass")
    }

    /// Our lock and sqlx's are the same lock: while sqlx's migrator lock is
    /// held, `run_startup_migrations` waits, and runs once it is released.
    #[tokio::test]
    async fn startup_migrations_share_the_sqlx_migrator_lock() {
        use sqlx::migrate::Migrate;
        let Some((admin_url, db, pool)) = setup_scratch_database("issue5993_lock").await else {
            return;
        };
        let mut holder = pool.acquire().await.expect("conn");
        holder.lock().await.expect("sqlx lock");

        let waiter_pool = pool.clone();
        let waiter = tokio::spawn(async move {
            let mut conn = waiter_pool.acquire().await.expect("conn");
            run_startup_migrations(&mut conn, &crate::MIGRATOR).await
        });
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert!(!waiter.is_finished(), "must wait for the sqlx lock");
        let ledger: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("ledger");
        assert!(!ledger, "nothing may migrate while the lock is held");

        holder.unlock().await.expect("sqlx unlock");
        drop(holder);
        tokio::time::timeout(std::time::Duration::from_secs(600), waiter)
            .await
            .expect("waiter finishes")
            .expect("join")
            .expect("migrations");
        assert!(invalid_indexes(&pool).await.is_empty());
        drop_scratch_database(&admin_url, pool, &db).await;
    }

    /// #5993: the three indexes the multi-replica first boot left INVALID
    /// with their migrations recorded are rebuilt on the next start, an
    /// INVALID `_ccnew` leftover of an interrupted rebuild is cleared, and a
    /// valid index is not touched.
    #[tokio::test]
    async fn invalid_index_recorded_as_applied_is_rebuilt_on_next_start() {
        let Some((admin_url, db, pool)) = setup_scratch_database("issue5993_rebuild").await else {
            return;
        };
        let mut conn = pool.acquire().await.expect("conn");
        run_startup_migrations(&mut conn, &crate::MIGRATOR)
            .await
            .expect("first boot");
        drop(conn);

        let broken = [
            "idx_artifacts_origin_upstream_url",
            "idx_artifacts_download_holds_quarantine",
            "idx_proxy_cache_download_holds",
        ];
        for name in broken {
            mark_index_invalid(&pool, name).await;
        }
        // What an interrupted `REINDEX INDEX CONCURRENTLY` leaves behind.
        sqlx::raw_sql(
            "CREATE INDEX idx_proxy_cache_download_holds_ccnew \
                 ON proxy_cache_artifacts (id)",
        )
        .execute(&pool)
        .await
        .expect("ccnew leftover");
        mark_index_invalid(&pool, "idx_proxy_cache_download_holds_ccnew").await;
        let untouched = index_oid(&pool, "idx_sync_tasks_artifact_id").await;
        assert!(untouched.is_some());
        assert_eq!(
            invalid_indexes(&pool).await.len(),
            broken.len() + 1,
            "setup"
        );

        let mut conn = pool.acquire().await.expect("conn");
        run_startup_migrations(&mut conn, &crate::MIGRATOR)
            .await
            .expect("next start");
        drop(conn);

        assert!(
            invalid_indexes(&pool).await.is_empty(),
            "every index must be valid after the next start"
        );
        for name in broken {
            assert_eq!(index_validity(&pool, name).await, Some(true), "{name}");
        }
        assert_eq!(
            index_oid(&pool, "idx_proxy_cache_download_holds_ccnew").await,
            None
        );
        assert_eq!(
            index_oid(&pool, "idx_sync_tasks_artifact_id").await,
            untouched,
            "a valid index is left alone"
        );

        // A healthy database: the repair is a no-op.
        let mut conn = pool.acquire().await.expect("conn");
        assert!(repair_invalid_concurrent_indexes(&mut conn)
            .await
            .expect("healthy")
            .is_empty());
        drop(conn);
        drop_scratch_database(&admin_url, pool, &db).await;
    }

    /// A rebuild that fails (here: a lock timeout behind another session's
    /// lock on the table, as a long transaction on an old-version pod causes
    /// during a rolling upgrade) does not fail startup. The index is reported
    /// in `failed`, stays in place, and the next start rebuilds it.
    #[tokio::test]
    async fn failed_rebuild_does_not_block_startup() {
        const NAME: &str = "idx_sync_tasks_artifact_id";
        let Some((admin_url, db, pool)) = setup_scratch_database("issue5993_rebuild_fail").await
        else {
            return;
        };
        let mut conn = pool.acquire().await.expect("conn");
        run_startup_migrations(&mut conn, &crate::MIGRATOR)
            .await
            .expect("first boot");
        mark_index_invalid(&pool, NAME).await;
        let oid = index_oid(&pool, NAME).await;

        // Conflicts with the SHARE UPDATE EXCLUSIVE lock REINDEX CONCURRENTLY
        // takes on the table.
        let mut holder = pool.begin().await.expect("holder tx");
        sqlx::query("LOCK TABLE sync_tasks IN SHARE UPDATE EXCLUSIVE MODE")
            .execute(&mut *holder)
            .await
            .expect("hold table lock");
        sqlx::query("SET lock_timeout = '200ms'")
            .execute(&mut *conn)
            .await
            .expect("lock_timeout");

        let report = repair_invalid_concurrent_indexes(&mut conn)
            .await
            .expect("a failed rebuild is not an error");
        assert_eq!(report.failed, vec![NAME.to_string()]);
        assert!(report.rebuilt.is_empty() && report.dropped.is_empty());
        assert!(!report.is_empty());
        assert_eq!(index_oid(&pool, NAME).await, oid, "the index stays");
        assert_eq!(index_validity(&pool, NAME).await, Some(false));
        // The session is usable, and the whole startup path succeeds.
        run_startup_migrations(&mut conn, &crate::MIGRATOR)
            .await
            .expect("startup with a failing rebuild");

        holder.rollback().await.expect("release table lock");
        run_startup_migrations(&mut conn, &crate::MIGRATOR)
            .await
            .expect("next start");
        assert_eq!(index_validity(&pool, NAME).await, Some(true));
        assert!(invalid_indexes(&pool).await.is_empty());
        drop(conn);
        drop_scratch_database(&admin_url, pool, &db).await;
    }

    /// #5993: four replicas booting together on a fresh database. Each has
    /// its own pool (its own sessions), as separate pods do. With a blocking
    /// `pg_advisory_lock` the waiters deadlock the holder's concurrent index
    /// builds; with the polling lock every replica succeeds and every index
    /// ends valid.
    #[tokio::test]
    async fn concurrent_first_boot_leaves_every_index_valid() {
        const REPLICAS: usize = 4;
        let Some((admin_url, db, pool)) = setup_scratch_database("issue5993_race").await else {
            return;
        };
        let url = with_database(&admin_url, &db);
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(REPLICAS));
        let mut replicas = Vec::new();
        for replica in 0..REPLICAS {
            let url = url.clone();
            let barrier = barrier.clone();
            replicas.push(async move {
                let pool = sqlx::postgres::PgPoolOptions::new()
                    .max_connections(2)
                    .connect(&url)
                    .await
                    .expect("replica pool");
                let mut conn = pool.acquire().await.expect("conn");
                barrier.wait().await;
                let outcome = run_startup_migrations(&mut conn, &crate::MIGRATOR).await;
                drop(conn);
                pool.close().await;
                outcome.map_err(|e| format!("replica {replica}: {e}"))
            });
        }
        // Polled together on this task: the replicas' sessions run in
        // parallel on the server, which is where the race is.
        let failures: Vec<String> = tokio::time::timeout(
            std::time::Duration::from_secs(900),
            futures::future::join_all(replicas),
        )
        .await
        .expect("replicas finish")
        .into_iter()
        .filter_map(|r| r.err())
        .collect();
        assert!(failures.is_empty(), "replicas failed: {failures:?}");

        assert!(
            invalid_indexes(&pool).await.is_empty(),
            "INVALID indexes after a concurrent first boot"
        );
        for (_, name) in CONCURRENT_INDEX_MIGRATIONS {
            assert_eq!(index_validity(&pool, name).await, Some(true), "{name}");
        }
        let pending: i64 =
            sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE NOT success")
                .fetch_one(&pool)
                .await
                .expect("ledger");
        assert_eq!(pending, 0);
        drop_scratch_database(&admin_url, pool, &db).await;
    }

    /// `(count, max version)` of the successful rows in `_sqlx_migrations`.
    async fn ledger_summary(pool: &PgPool) -> (i64, Option<i64>) {
        sqlx::query_as("SELECT count(*), max(version) FROM _sqlx_migrations WHERE success")
            .fetch_one(pool)
            .await
            .expect("ledger")
    }

    /// #6194: `db-migrate` brings a fresh database to the latest migration,
    /// and the server path run afterwards finds nothing left to apply.
    #[tokio::test]
    async fn db_migrate_reaches_latest_and_startup_is_a_no_op_after_it() {
        let Some((admin_url, db, pool)) = setup_scratch_database("issue6194_db_migrate").await
        else {
            return;
        };
        let up: Vec<i64> = crate::MIGRATOR
            .iter()
            .filter(|m| !m.migration_type.is_down_migration())
            .map(|m| m.version)
            .collect();
        let latest = (up.len() as i64, up.iter().copied().max());

        crate::cli::db_migrate::run(&with_database(&admin_url, &db))
            .await
            .expect("db-migrate");
        assert_eq!(ledger_summary(&pool).await, latest);
        let applied_at = installed_on(&pool, latest.1.expect("migrations")).await;

        apply_schema_migrations(&pool).await.expect("second run");
        assert_eq!(ledger_summary(&pool).await, latest);
        assert_eq!(
            installed_on(&pool, latest.1.expect("migrations")).await,
            applied_at,
            "the second run must not re-apply anything"
        );
        assert!(invalid_indexes(&pool).await.is_empty());
        drop_scratch_database(&admin_url, pool, &db).await;
    }

    /// The `SKIP_MIGRATIONS=true` path: the ledger repairs run and no-op on a
    /// fresh database, and nothing is migrated.
    #[tokio::test]
    async fn repair_migration_ledger_alone_migrates_nothing() {
        let Some((admin_url, db, pool)) = setup_scratch_database("issue6194_skip").await else {
            return;
        };
        repair_migration_ledger(&pool).await.expect("repairs");
        let ledger: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("ledger");
        assert!(!ledger, "repairs must not create the ledger");
        drop_scratch_database(&admin_url, pool, &db).await;
    }

    /// The newest migration this binary embeds.
    fn latest_embedded() -> i64 {
        crate::MIGRATOR
            .iter()
            .filter(|m| !m.migration_type.is_down_migration())
            .map(|m| m.version)
            .max()
            .expect("migrations")
    }

    async fn ledger_has(pool: &PgPool, version: i64) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM _sqlx_migrations WHERE version = $1)")
            .bind(version)
            .fetch_one(pool)
            .await
            .expect("ledger")
    }

    /// #6591: with `SKIP_MIGRATIONS=true` a binary that embeds a migration
    /// the database has not applied (its migration Job failed or never ran)
    /// refuses to start, names the version and the fix, and applies nothing.
    #[tokio::test]
    async fn skip_migrations_refuses_a_database_behind_the_binary_6591() {
        let Some(db) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let latest = latest_embedded();
        sqlx::query("DELETE FROM _sqlx_migrations WHERE version = $1")
            .bind(latest)
            .execute(&db.pool)
            .await
            .expect("unrecord the latest migration");

        let err = prepare_schema(&db.pool, true)
            .await
            .expect_err("a database behind the binary must refuse")
            .to_string();
        assert!(err.contains("SKIP_MIGRATIONS=true"), "{err}");
        assert!(err.contains(&format!("[{latest}]")), "{err}");
        assert!(err.contains("artifact-keeper db-migrate"), "{err}");
        assert!(!ledger_has(&db.pool, latest).await, "nothing is applied");
    }

    /// #6591: a fresh database has no ledger at all, the same refusal, and
    /// the check does not create the ledger.
    #[tokio::test]
    async fn skip_migrations_refuses_a_database_without_a_ledger_6591() {
        let Some((admin_url, db, pool)) = setup_scratch_database("issue6591_fresh").await else {
            return;
        };
        let err = prepare_schema(&pool, true)
            .await
            .expect_err("a fresh database must refuse")
            .to_string();
        let ledger: bool = sqlx::query_scalar("SELECT to_regclass('_sqlx_migrations') IS NOT NULL")
            .fetch_one(&pool)
            .await
            .expect("ledger");
        drop_scratch_database(&admin_url, pool, &db).await;
        assert!(err.contains("no migration ledger"), "{err}");
        assert!(err.contains("artifact-keeper db-migrate"), "{err}");
        assert!(!ledger, "the check must not create the ledger");
    }

    /// #6591: a migration recorded as failed is not applied: refused, named
    /// as failed.
    #[tokio::test]
    async fn skip_migrations_refuses_a_failed_migration_6591() {
        let Some(db) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let latest = latest_embedded();
        sqlx::query("UPDATE _sqlx_migrations SET success = false WHERE version = $1")
            .bind(latest)
            .execute(&db.pool)
            .await
            .expect("mark failed");

        let err = prepare_schema(&db.pool, true)
            .await
            .expect_err("a failed migration must refuse")
            .to_string();
        assert!(
            err.contains(&format!("[{latest}] are recorded as failed")),
            "{err}"
        );
    }

    /// #6591: what still starts with `SKIP_MIGRATIONS=true`: a ledger ahead
    /// of the binary (the rollback case) and an applied migration whose
    /// checksum differs (the ledger repairs rewrite checksums).
    #[tokio::test]
    async fn skip_migrations_starts_on_a_newer_ledger_and_a_changed_checksum_6591() {
        let Some(db) = crate::testing::try_isolated_pool().await else {
            return;
        };
        let latest = latest_embedded();
        prepare_schema(&db.pool, true)
            .await
            .expect("an up to date database starts");

        sqlx::query(
            "INSERT INTO _sqlx_migrations (version, description, success, checksum, \
             execution_time) VALUES ($1, 'contract of 1 from a newer release', true, \
             '\\x00'::bytea, 1)",
        )
        .bind(latest + 1000)
        .execute(&db.pool)
        .await
        .expect("record a newer migration");
        prepare_schema(&db.pool, true)
            .await
            .expect("a ledger ahead of the binary starts");

        sqlx::query("UPDATE _sqlx_migrations SET checksum = '\\x00'::bytea WHERE version = $1")
            .bind(latest)
            .execute(&db.pool)
            .await
            .expect("change a checksum");
        prepare_schema(&db.pool, true)
            .await
            .expect("a changed checksum is logged, not refused");
    }
}
