//! Persistent first-boot admin setup completion marker (#7430).
//!
//! `users.must_change_password` is reused by admin password resets, forced
//! changes and password expiry. The API-wide setup lock and the regeneration
//! of the built-in admin password belong to first-boot setup only, so
//! completion is recorded once in the `admin_setup_completed` singleton table.

use crate::error::{AppError, Result};

/// Whether first-boot admin setup has already completed.
///
/// The singleton marker is written once when setup finishes (or backfilled by
/// migration 492 on existing installations). A built-in admin whose password
/// was changed after account creation also proves setup completed, which keeps
/// a restored backup without the marker from re-arming the gate (#7430).
pub async fn is_setup_completed(db: impl sqlx::PgExecutor<'_>) -> Result<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM admin_setup_completed) \
         OR EXISTS(SELECT 1 FROM users \
           WHERE username = 'admin' AND is_admin = true AND external_id IS NULL \
             AND password_changed_at > created_at)",
    )
    .fetch_one(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))
}

/// Record that first-boot admin setup has completed. Idempotent.
pub async fn mark_setup_completed(db: impl sqlx::PgExecutor<'_>) -> Result<()> {
    sqlx::query(
        "INSERT INTO admin_setup_completed (singleton) VALUES (TRUE) \
         ON CONFLICT (singleton) DO NOTHING",
    )
    .execute(db)
    .await
    .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}

/// Clear the marker when a fresh built-in admin with a pending setup change is
/// provisioned, so the new first-boot setup still gates the API.
pub async fn clear_setup_completed(db: impl sqlx::PgExecutor<'_>) -> Result<()> {
    sqlx::query("DELETE FROM admin_setup_completed")
        .execute(db)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;
    Ok(())
}
