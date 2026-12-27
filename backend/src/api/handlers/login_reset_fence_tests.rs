//! GHSA-6xq2-hhr6-v5wg: a password change ends the logins, rotations and
//! second-factor tickets that are in flight, not only the sessions that already
//! exist. Row locks held by the test put the two sides in the order that used
//! to leak a session. Only the last test relies on timing: it drives the real
//! reset route while a slow password hash is being checked.

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sqlx::PgPool;
use uuid::Uuid;

use axum::extract::{Path, State};
use axum::{Extension, Json};

use crate::api::handlers::test_db_helpers as tdh;
use crate::api::handlers::users::{change_password, reset_password, ChangePasswordRequest};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::error::AppError;
use crate::services::auth_service::{bcrypt_verify_counter, invalidate_user_tokens, AuthService};

const OLD_PASSWORD: &str = "Correct-Horse-Battery-2026";

struct Rig {
    pool: PgPool,
    state: SharedState,
    auth: Arc<AuthService>,
    user_id: Uuid,
    username: String,
}

impl Rig {
    async fn new() -> Option<Self> {
        // Blocked connections add up here: more than `tdh::try_pool` allows.
        let pool = crate::testing::try_pool_with(8).await?;
        let (user_id, username) = tdh::create_user(&pool).await;
        let hash = AuthService::hash_password(OLD_PASSWORD)
            .await
            .expect("hash password");
        sqlx::query(
            "UPDATE users SET password_hash = $2, last_login_at = NULL, \
             password_changed_at = NOW() - INTERVAL '60 seconds', \
             privileges_changed_at = NOW() - INTERVAL '60 seconds' WHERE id = $1",
        )
        .bind(user_id)
        .bind(hash)
        .execute(&pool)
        .await
        .expect("store password hash");
        let state = tdh::build_state(pool.clone(), "/tmp");
        let auth = Arc::new(AuthService::new(
            pool.clone(),
            Arc::new(state.config.clone()),
        ));
        Some(Self {
            pool,
            state,
            auth,
            user_id,
            username,
        })
    }

    /// Wait until `count` backends wait, directly or behind another waiter, for
    /// a lock of the backend `holder`.
    async fn wait_for_blocked(&self, holder: i32, count: i64) {
        for _ in 0..200 {
            let blocked: i64 = sqlx::query_scalar(
                "WITH direct AS ( \
                     SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)) \
                 ) \
                 SELECT COUNT(*) FROM pg_stat_activity a \
                 WHERE a.pid IN (SELECT pid FROM direct) \
                    OR pg_blocking_pids(a.pid) && ARRAY(SELECT pid FROM direct)",
            )
            .bind(holder)
            .fetch_one(&self.pool)
            .await
            .expect("read lock waits");
            if blocked >= count {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("{count} backend(s) should be waiting for a lock");
    }

    async fn teardown(self) {
        tdh::cleanup_user(&self.pool, self.user_id).await;
    }
}

/// A login that verified the old password, and has not issued its tokens when
/// the new hash commits, is refused.
#[tokio::test]
async fn a_login_in_flight_during_a_password_change_gets_no_session() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let control = rig.auth.authenticate(&rig.username, OLD_PASSWORD).await;
    assert!(control.is_ok(), "control: {:?}", control.err());
    // Makes the next login write the user row again, which is where it waits.
    sqlx::query("UPDATE users SET last_login_at = NULL WHERE id = $1")
        .bind(rig.user_id)
        .execute(&rig.pool)
        .await
        .expect("clear last login");

    let mut change = rig.pool.begin().await.expect("begin");
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *change)
        .await
        .expect("backend pid");
    sqlx::query(
        "UPDATE users SET password_hash = 'changed', password_changed_at = NOW() WHERE id = $1",
    )
    .bind(rig.user_id)
    .execute(&mut *change)
    .await
    .expect("change password");
    let login = tokio::spawn({
        let (auth, username) = (rig.auth.clone(), rig.username.clone());
        async move { auth.authenticate(&username, OLD_PASSWORD).await.is_ok() }
    });
    rig.wait_for_blocked(holder, 1).await;
    change.commit().await.expect("commit the change");
    let signed_in = login.await.expect("login task");
    rig.teardown().await;
    assert!(
        !signed_in,
        "a login with the replaced password was given a session"
    );
}

/// A rotation that overlaps the revoke-all sweep leaves no refresh token that
/// still works, whichever of the two goes first.
#[tokio::test]
async fn a_rotation_in_flight_does_not_escape_the_sweep() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let (_, first) = rig
        .auth
        .authenticate(&rig.username, OLD_PASSWORD)
        .await
        .expect("sign in");
    let (_, second) = rig
        .auth
        .refresh_tokens(&first.refresh_token)
        .await
        .expect("control: a rotation without a sweep works");

    // Holding the user row stops the rotation inside its transaction; the sweep
    // then starts while the successor row is not committed.
    let mut hold = rig.pool.begin().await.expect("begin");
    let holder: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *hold)
        .await
        .expect("backend pid");
    sqlx::query("SELECT 1 FROM users WHERE id = $1 FOR UPDATE")
        .bind(rig.user_id)
        .execute(&mut *hold)
        .await
        .expect("hold the user row");
    let rotation = tokio::spawn({
        let auth = rig.auth.clone();
        async move { auth.refresh_tokens(&second.refresh_token).await }
    });
    rig.wait_for_blocked(holder, 1).await;
    let sweep = tokio::spawn({
        let (auth, user_id) = (rig.auth.clone(), rig.user_id);
        async move { auth.revoke_all_refresh_token_families(user_id).await }
    });
    rig.wait_for_blocked(holder, 2).await;
    hold.commit().await.expect("release the user row");

    let rotated = rotation.await.expect("rotation task");
    sweep.await.expect("sweep task").expect("sweep");
    let survives = match rotated {
        Ok((_, pair)) => rig.auth.refresh_tokens(&pair.refresh_token).await.is_ok(),
        Err(_) => false,
    };
    rig.teardown().await;
    assert!(!survives, "a refresh token outlived the revoke-all sweep");
}

/// The tickets a login hands out before the second factor stand for the
/// password, so they end when it changes.
#[tokio::test]
async fn a_second_factor_ticket_ends_with_the_password() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let user = rig.auth.load_active_user(rig.user_id).await.expect("user");
    let mint = || {
        let pending = rig.auth.generate_totp_pending_token(&user).expect("mint");
        let enroll = rig
            .auth
            .generate_totp_enrollment_token(&user)
            .expect("mint");
        [
            rig.auth.validate_totp_pending_token(&pending),
            rig.auth.validate_totp_enrollment_token(&enroll),
        ]
        .map(|claims| claims.expect("a fresh ticket validates"))
    };

    for claims in mint() {
        let used = rig.auth.consume_totp_pending_jti(&claims).await;
        assert!(used.is_ok(), "control {}: {used:?}", claims.token_type);
    }

    let stale = mint();
    tokio::time::sleep(Duration::from_millis(20)).await;
    // What the change and reset handlers call once the new hash is stored.
    invalidate_user_tokens(rig.user_id);
    let mut accepted = Vec::new();
    for claims in &stale {
        if rig.auth.consume_totp_pending_jti(claims).await.is_ok() {
            accepted.push(claims.token_type.clone());
        }
    }
    rig.teardown().await;
    assert!(
        accepted.is_empty(),
        "tickets of the old password: {accepted:?}"
    );
}

/// A user who changes their own password and signs in again at once keeps the
/// new session. Only the old one ends.
#[tokio::test]
async fn a_session_started_right_after_the_own_password_change_can_be_renewed() {
    const NEW_PASSWORD: &str = "Different-Horse-Battery-2027";
    let Some(rig) = Rig::new().await else {
        return;
    };
    let (_, old) = rig
        .auth
        .authenticate(&rig.username, OLD_PASSWORD)
        .await
        .expect("sign in");
    let changed = change_password(
        State(rig.state.clone()),
        Extension(tdh::make_auth(rig.user_id, &rig.username)),
        Path(rig.user_id),
        Json(ChangePasswordRequest {
            current_password: Some(OLD_PASSWORD.to_string()),
            new_password: NEW_PASSWORD.to_string(),
        }),
    )
    .await;
    let signed_in = rig.auth.authenticate(&rig.username, NEW_PASSWORD).await;
    let renewed = match &signed_in {
        Ok((_, pair)) => rig
            .auth
            .refresh_tokens(&pair.refresh_token)
            .await
            .map(|_| ()),
        Err(_) => Ok(()),
    };
    let old_renewed = rig.auth.refresh_tokens(&old.refresh_token).await.is_ok();
    rig.teardown().await;

    assert!(changed.is_ok(), "the change: {:?}", changed.err());
    assert!(signed_in.is_ok(), "the sign-in: {:?}", signed_in.err());
    assert!(renewed.is_ok(), "the new session: {:?}", renewed.err());
    assert!(!old_renewed, "the old session outlived the change");
}

/// An administrator resets the password while a login checks the old one: the
/// login gets no session that outlives the reset.
#[tokio::test]
async fn a_login_in_flight_during_an_admin_reset_does_not_survive_it() {
    let Some(rig) = Rig::new().await else {
        return;
    };
    let (admin_id, admin_name) = tdh::create_user(&rig.pool).await;
    // A slow hash keeps the login in the password check while the reset runs.
    let slow = tokio::task::spawn_blocking(|| bcrypt::hash(OLD_PASSWORD, 15).expect("hash"))
        .await
        .expect("hash task");
    sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
        .bind(rig.user_id)
        .bind(&slow)
        .execute(&rig.pool)
        .await
        .expect("store the slow hash");

    // The counter goes up when the password check starts, which is after the
    // login read the account.
    let checks = || bcrypt_verify_counter().load(Ordering::Relaxed);
    let before = checks();
    let login = tokio::spawn({
        let (auth, username) = (rig.auth.clone(), rig.username.clone());
        async move { auth.authenticate(&username, OLD_PASSWORD).await }
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    while checks() == before {
        assert!(
            Instant::now() < deadline,
            "the login never checked the password"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let admin = AuthExtension {
        is_admin: true,
        ..tdh::make_auth(admin_id, &admin_name)
    };
    let reset = reset_password(
        State(rig.state.clone()),
        Extension(admin),
        Path(rig.user_id),
    )
    .await;
    let overlapped = !login.is_finished();
    let outcome = login.await.expect("login task");
    let old_password = rig.auth.authenticate(&rig.username, OLD_PASSWORD).await;
    let survives = match &outcome {
        Ok((_, pair)) => rig.auth.refresh_tokens(&pair.refresh_token).await.is_ok(),
        Err(_) => false,
    };
    tdh::cleanup_user(&rig.pool, admin_id).await;
    rig.teardown().await;

    assert!(reset.is_ok(), "control: {:?}", reset.err());
    assert!(
        overlapped,
        "control: the reset ended while the login was running"
    );
    assert!(old_password.is_err(), "control: the old password is gone");
    assert!(
        matches!(outcome, Ok(_) | Err(AppError::Authentication(_))),
        "the login failed for another reason: {:?}",
        outcome.err()
    );
    assert!(
        !survives,
        "a session of the old password outlived the reset"
    );
}
