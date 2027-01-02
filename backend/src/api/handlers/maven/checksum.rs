//! Computed checksums for gated hosted Maven artifacts (#7745).
//! Uploaded sidecars and remote members have separate resolution rules.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};

use axum::response::Response;
use futures::StreamExt;
use once_cell::sync::Lazy;
use sha2::Digest;
use sqlx::PgPool;
use tokio::sync::OnceCell;
use tracing::warn;
use uuid::Uuid;

use super::{checksum_suffix, is_hex_of_len, ChecksumTarget, ChecksumType};
use crate::api::handlers::error_helpers::{map_db_err, map_storage_err};
use crate::api::SharedState;
use crate::storage::verify::{parse_sha256_hex, verify_sha256_stream};
use crate::storage::{StorageBackend, StorageLocation};

// Exact paths and SNAPSHOT aliases meet on the same row. A redeploy may
// reuse both the id and storage key, so include the content identity too.
type Key = (Uuid, String, ChecksumType);
static FLIGHTS: Lazy<Mutex<HashMap<Key, Weak<Flight>>>> = Lazy::new(Default::default);

struct Flight {
    key: Key,
    result: OnceCell<Result<String, String>>,
}

impl Flight {
    fn join(key: Key) -> Arc<Self> {
        let mut flights = FLIGHTS.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(active) = flights.get(&key).and_then(Weak::upgrade) {
            return active;
        }
        let flight = Arc::new(Self {
            key: key.clone(),
            result: OnceCell::new(),
        });
        flights.insert(key, Arc::downgrade(&flight));
        flight
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        // The last request may be cancelled. A new flight could already
        // have replaced this one between the last Arc drop and this lock.
        let mut flights = FLIGHTS.lock().unwrap_or_else(|e| e.into_inner());
        if flights
            .get(&self.key)
            .is_some_and(|w| std::ptr::eq(w.as_ptr(), self))
        {
            flights.remove(&self.key);
        }
    }
}

pub(super) async fn resolve(
    state: &SharedState,
    location: &StorageLocation,
    target: &ChecksumTarget,
    kind: ChecksumType,
) -> Result<String, Response> {
    match kind {
        ChecksumType::Sha256 => Ok(target.checksum_sha256.clone()),
        ChecksumType::Sha1 => {
            fallback::<sha1::Sha1>(
                state,
                location,
                target,
                kind,
                target.checksum_sha1.as_deref(),
            )
            .await
        }
        ChecksumType::Md5 => {
            fallback::<md5::Md5>(
                state,
                location,
                target,
                kind,
                target.checksum_md5.as_deref(),
            )
            .await
        }
        ChecksumType::Sha512 => fallback::<sha2::Sha512>(state, location, target, kind, None).await,
    }
}

async fn fallback<D: Digest>(
    state: &SharedState,
    location: &StorageLocation,
    target: &ChecksumTarget,
    kind: ChecksumType,
    stored: Option<&str>,
) -> Result<String, Response> {
    let len = 2 * <D as Digest>::output_size();
    if let Some(value) = stored.filter(|v| is_hex_of_len(v, len)) {
        return Ok(value.to_owned());
    }
    // A legacy placeholder cannot identify a version. Preserve streaming
    // for such rows without sharing or persisting an unverifiable result.
    let Some(expected) = parse_sha256_hex(&target.checksum_sha256) else {
        let storage = state.storage_for_repo_or_500(location)?;
        return hash::<D>(&*storage, target, None)
            .await
            .map_err(map_storage_err);
    };

    let flight = Flight::join((target.id, target.checksum_sha256.clone(), kind));
    // OnceCell lets a waiter take over if the initializer disconnects.
    // Share stream errors with the current waiters. Nothing is retained
    // in memory after the last participant leaves.
    let result = flight
        .result
        .get_or_try_init(|| async {
            // A previous flight may have finished between the initial lookup
            // and joining. Never hold a connection while reading the object.
            let stored = lookup(&state.db, target, kind).await?;
            if let Some(value) = stored.filter(|v| is_hex_of_len(v, len)) {
                return Ok::<_, Response>(Ok(value));
            }
            let storage = state.storage_for_repo_or_500(location)?;
            let result = hash::<D>(&*storage, target, Some(expected)).await;
            if let Ok(value) = &result {
                if let Err(error) = persist(&state.db, target, kind, value).await {
                    // A failed cache write must not turn a verified read into a 500.
                    warn!(%error, artifact_id = %target.id, "could not persist Maven checksum");
                }
            }
            Ok(result)
        })
        .await?;
    result.clone().map_err(map_storage_err)
}

async fn lookup(
    db: &PgPool,
    target: &ChecksumTarget,
    kind: ChecksumType,
) -> Result<Option<String>, Response> {
    sqlx::query_scalar::<_, Option<String>>(
        "SELECT CASE $4::text
             WHEN 'sha1' THEN a.checksum_sha1
             WHEN 'md5' THEN a.checksum_md5
             WHEN 'sha512' THEN (SELECT checksum_sha512 FROM maven_artifact_sha512
                                 WHERE artifact_id = a.id AND checksum_sha256 = a.checksum_sha256)
         END FROM artifacts a
         WHERE a.id = $1 AND a.checksum_sha256 = $2 AND a.storage_key = $3 AND NOT a.is_deleted",
    )
    .bind(target.id)
    .bind(&target.checksum_sha256)
    .bind(&target.storage_key)
    .bind(checksum_suffix(kind))
    .fetch_optional(db)
    .await
    .map_err(map_db_err)?
    .ok_or_else(|| map_storage_err("Maven artifact changed before checksum calculation"))
}

async fn hash<D: Digest>(
    storage: &dyn StorageBackend,
    target: &ChecksumTarget,
    expected: Option<[u8; 32]>,
) -> Result<String, String> {
    let mut stream = storage
        .get_stream(&target.storage_key)
        .await
        .map_err(|e| e.to_string())?;
    // Check the bytes in the same pass, including early EOF and an overwrite
    // of a path-keyed object that has not yet reached the database.
    if let Some(expected) = expected {
        stream = verify_sha256_stream(stream, expected, None, target.id.to_string());
    }
    let mut digest = D::new();
    while let Some(chunk) = stream.next().await {
        digest.update(chunk.map_err(|e| e.to_string())?);
    }
    Ok(hex::encode(digest.finalize()))
}

async fn persist(
    db: &PgPool,
    target: &ChecksumTarget,
    kind: ChecksumType,
    value: &str,
) -> Result<(), sqlx::Error> {
    // Re-check the version at write time. Leave any valid digest filled
    // concurrently by another backend alone, and preserve updated_at.
    let statement = match kind {
        ChecksumType::Sha1 => sqlx::query(
            "UPDATE artifacts SET checksum_sha1 = $4
             WHERE id = $1 AND checksum_sha256 = $2 AND storage_key = $3 AND NOT is_deleted
               AND (checksum_sha1 IS NULL OR checksum_sha1 !~ '^[0-9a-f]{40}$')",
        ),
        ChecksumType::Md5 => sqlx::query(
            "UPDATE artifacts SET checksum_md5 = $4
             WHERE id = $1 AND checksum_sha256 = $2 AND storage_key = $3 AND NOT is_deleted
               AND (checksum_md5 IS NULL OR checksum_md5 !~ '^[0-9a-f]{32}$')",
        ),
        ChecksumType::Sha512 => sqlx::query(
            "INSERT INTO maven_artifact_sha512 (artifact_id, checksum_sha256, checksum_sha512)
             SELECT id, checksum_sha256, $4 FROM artifacts
             WHERE id = $1 AND checksum_sha256 = $2 AND storage_key = $3 AND NOT is_deleted
             FOR SHARE
             ON CONFLICT (artifact_id) DO UPDATE SET
                 checksum_sha256 = EXCLUDED.checksum_sha256, checksum_sha512 = EXCLUDED.checksum_sha512
             WHERE maven_artifact_sha512.checksum_sha256 <> EXCLUDED.checksum_sha256
                OR maven_artifact_sha512.checksum_sha512 !~ '^[0-9a-f]{128}$'",
        ),
        ChecksumType::Sha256 => return Ok(()),
    };
    statement
        .bind(target.id)
        .bind(&target.checksum_sha256)
        .bind(&target.storage_key)
        .bind(value)
        .execute(db)
        .await?;
    Ok(())
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod tests {
    use super::super::{compute_checksum, resolve_checksum_target};
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;

    #[tokio::test]
    async fn cancellation_releases_a_waiter_and_errors_are_retryable() {
        let id = Uuid::new_v4();
        let key = (id, "a".repeat(64), ChecksumType::Sha1);
        let leader = Flight::join(key.clone());
        let waiter = Flight::join(key.clone());
        assert!(Arc::ptr_eq(&leader, &waiter));
        for other in [
            (id, key.1.clone(), ChecksumType::Sha512),
            (id, "b".repeat(64), key.2),
            (Uuid::new_v4(), key.1.clone(), key.2),
        ] {
            assert!(!Arc::ptr_eq(&leader, &Flight::join(other)));
        }

        let mut pending = Box::pin(leader.result.get_or_init(std::future::pending));
        assert!(futures::poll!(&mut pending).is_pending());
        let mut waiting = Box::pin(
            waiter
                .result
                .get_or_init(|| async { Err("read failed".into()) }),
        );
        assert!(futures::poll!(&mut waiting).is_pending());
        drop(pending);
        assert!(waiting.await.is_err());
        assert!(leader.result.get().unwrap().is_err());
        drop(leader);
        drop(waiter);
        assert!(!FLIGHTS.lock().unwrap().contains_key(&key));
        assert!(Flight::join(key).result.get().is_none());
    }

    #[tokio::test]
    async fn checksum_writes_follow_the_content_even_if_id_and_key_are_reused() {
        let Some(fx) = tdh::Fixture::setup("local", "maven").await else {
            return;
        };
        let path = "org/example/sample/1.0/sample-1.0.jar";
        let id = tdh::seed_corrupt_artifact(
            &fx,
            path,
            "sample",
            "1.0",
            "application/java-archive",
            b"old",
            b"new",
        )
        .await;
        let old = resolve_checksum_target(&fx.pool, fx.repo_id, path)
            .await
            .unwrap()
            .unwrap();
        let location = fx.repo_info("local", None).storage_location();
        // Object already replaced, row still old. A checksum for the new
        // bytes must not be cached under the old identity.
        assert!(resolve(&fx.state, &location, &old, ChecksumType::Sha1)
            .await
            .is_err());
        assert!(lookup(&fx.pool, &old, ChecksumType::Sha1)
            .await
            .unwrap()
            .is_none());
        let prior = compute_checksum(b"old", ChecksumType::Sha512);
        persist(&fx.pool, &old, ChecksumType::Sha512, &prior)
            .await
            .unwrap();
        sqlx::query(
            "UPDATE artifacts SET checksum_sha256 = $2, checksum_md5 = 'invalid' WHERE id = $1",
        )
        .bind(id)
        .bind(compute_checksum(b"new", ChecksumType::Sha256))
        .execute(&fx.pool)
        .await
        .unwrap();
        let new = resolve_checksum_target(&fx.pool, fx.repo_id, path)
            .await
            .unwrap()
            .unwrap();
        assert!(lookup(&fx.pool, &new, ChecksumType::Sha512)
            .await
            .unwrap()
            .is_none());
        // A slow reader of the previous version completes after the update.
        persist(&fx.pool, &old, ChecksumType::Sha1, &"a".repeat(40))
            .await
            .unwrap();
        assert!(lookup(&fx.pool, &new, ChecksumType::Sha1)
            .await
            .unwrap()
            .is_none());
        for kind in [ChecksumType::Md5, ChecksumType::Sha1, ChecksumType::Sha512] {
            let expected = compute_checksum(b"new", kind);
            assert_eq!(
                resolve(&fx.state, &location, &new, kind).await.unwrap(),
                expected
            );
            persist(&fx.pool, &old, kind, &compute_checksum(b"old", kind))
                .await
                .unwrap();
            assert_eq!(
                lookup(&fx.pool, &new, kind).await.unwrap().unwrap(),
                expected
            );
        }
        fx.teardown().await;
    }
}
