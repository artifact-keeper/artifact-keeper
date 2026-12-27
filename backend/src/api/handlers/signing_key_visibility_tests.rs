//! A signing key is shown to those who can see a repository it belongs to or
//! signs for, and to signing administrators. To anyone else it answers like a
//! key that does not exist.
//!
//! Router-level: every request goes through `create_router` with a session
//! JWT or an API token that was really minted and stored, so the auth
//! middleware decides what the principal is. Refusals are compared with the
//! answer for an id that names nothing, in status and body.

#[cfg(ak_test_shard = "router")]
#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use bytes::Bytes;
    use serde_json::Value;
    use uuid::Uuid;

    use crate::api::handlers::test_db_helpers as tdh;
    use crate::api::SharedState;

    /// Every read of one key. `{}` is the key id.
    const KEY_ROUTES: &[&str] = &[
        "/api/v1/signing/keys/{}",
        "/api/v1/signing/keys/{}/public",
        "/api/v1/signing/keys/{}/trust-attestation",
        "/api/v1/signing/keys/{}/trust-attestation/challenge",
    ];

    const READ: &[&str] = &["read:artifacts", "read:repositories"];

    struct Rig {
        pool: sqlx::PgPool,
        state: SharedState,
        /// Private; `reader` reads it. Has `hidden_key`, which signs for it.
        hidden: Uuid,
        /// Private; `reader` reads it. Signed by `shared_key`.
        second: Uuid,
        /// Public; nobody holds a grant. Has `open_key`, which signs for it.
        open: Uuid,
        hidden_key: Uuid,
        open_key: Uuid,
        /// No repository of its own; signs for `second`.
        shared_key: Uuid,
        /// No repository, and signs for none.
        unused_key: Uuid,
        reader: Uuid,
        /// No grant anywhere.
        outsider: Uuid,
        admin: Uuid,
    }

    async fn seed_key(pool: &sqlx::PgPool, repo: Option<Uuid>) -> Uuid {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO signing_keys (id, repository_id, name, key_type, public_key_pem, \
             private_key_enc, algorithm) VALUES ($1, $2, $3, 'rsa', $4, '\\x00', 'rsa2048')",
        )
        .bind(id)
        .bind(repo)
        .bind(format!("name-{id}"))
        .bind(format!("pem-{id}"))
        .execute(pool)
        .await
        .expect("seed a signing key");
        id
    }

    async fn sign_with(pool: &sqlx::PgPool, repo: Uuid, key: Uuid) {
        sqlx::query(
            "INSERT INTO repository_signing_config (repository_id, signing_key_id, \
             sign_metadata) VALUES ($1, $2, true)",
        )
        .bind(repo)
        .bind(key)
        .execute(pool)
        .await
        .expect("seed the signing config");
    }

    impl Rig {
        async fn new(pool: sqlx::PgPool) -> Self {
            let (hidden, _, dir) = tdh::create_repo(&pool, "local", "generic").await;
            let (second, _, _) = tdh::create_repo(&pool, "local", "generic").await;
            let (open, _, _) = tdh::create_repo(&pool, "local", "generic").await;
            sqlx::query(
                "UPDATE repositories SET visibility = 'public'::repository_visibility, \
                 is_public = true WHERE id = $1",
            )
            .bind(open)
            .execute(&pool)
            .await
            .expect("make public");
            let hidden_key = seed_key(&pool, Some(hidden)).await;
            let open_key = seed_key(&pool, Some(open)).await;
            let shared_key = seed_key(&pool, None).await;
            let unused_key = seed_key(&pool, None).await;
            sign_with(&pool, hidden, hidden_key).await;
            sign_with(&pool, open, open_key).await;
            sign_with(&pool, second, shared_key).await;
            let (reader, _) = tdh::create_user(&pool).await;
            let (outsider, _) = tdh::create_user(&pool).await;
            let (admin, _) = tdh::create_user(&pool).await;
            sqlx::query("UPDATE users SET is_admin = true WHERE id = $1")
                .bind(admin)
                .execute(&pool)
                .await
                .expect("make admin");
            for repo in [hidden, second] {
                tdh::grant_repo_role(&pool, repo, reader, "reader").await;
            }
            let state = tdh::build_state(pool.clone(), dir.to_str().expect("utf8"));
            Self {
                pool,
                state,
                hidden,
                second,
                open,
                hidden_key,
                open_key,
                shared_key,
                unused_key,
                reader,
                outsider,
                admin,
            }
        }

        async fn session(&self, user: Uuid) -> String {
            tdh::bearer_for(&self.state, user).await
        }

        /// A stored API token for `user`, restricted to `repos` when given.
        async fn token(&self, user: Uuid, scopes: &[&str], repos: Option<&[Uuid]>) -> String {
            let auth = crate::services::auth_service::AuthService::new(
                self.pool.clone(),
                Arc::new(self.state.config.clone()),
            );
            let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
            let (token, id) = auth
                .generate_api_token(user, "signing-keys", scopes, Some(1))
                .await
                .expect("mint token");
            if let Some(repos) = repos {
                crate::services::repo_selector_service::store_token_selector(
                    &self.pool,
                    id,
                    &crate::services::repo_selector_service::inherited_token_selector(repos),
                )
                .await
                .expect("store selector");
            }
            format!("Bearer {token}")
        }

        async fn get(&self, bearer: &str, uri: &str) -> (StatusCode, Bytes) {
            let app = crate::api::routes::create_router(self.state.clone());
            let req = Request::builder()
                .uri(uri)
                .header("authorization", bearer)
                .body(Body::empty())
                .expect("request");
            tdh::send(app, req).await
        }

        /// Which of the rig's four keys a listing shows. Other tests share the
        /// database, so any further key is ignored; `total` must count them.
        async fn listed(&self, who: &str, bearer: &str, query: &str) -> Vec<Uuid> {
            let uri = format!("/api/v1/signing/keys{query}");
            let (status, body) = self.get(bearer, &uri).await;
            let text = String::from_utf8_lossy(&body);
            assert_eq!(status, StatusCode::OK, "{who}: GET {uri}: {text}");
            let json: Value = serde_json::from_slice(&body).expect("json");
            let keys = json["keys"].as_array().expect("keys").clone();
            assert_eq!(json["total"], keys.len(), "{who}: GET {uri}: total");
            let ids: Vec<&str> = keys.iter().filter_map(|k| k["id"].as_str()).collect();
            [
                self.hidden_key,
                self.open_key,
                self.shared_key,
                self.unused_key,
            ]
            .into_iter()
            .filter(|id| ids.contains(&id.to_string().as_str()))
            .collect()
        }

        /// Every by-id read of `key` serves it.
        async fn assert_key_served(&self, who: &str, bearer: &str, key: Uuid) {
            for route in KEY_ROUTES {
                let uri = route.replace("{}", &key.to_string());
                let (status, body) = self.get(bearer, &uri).await;
                let text = String::from_utf8_lossy(&body);
                assert_eq!(status, StatusCode::OK, "{who}: GET {uri}: {text}");
            }
        }

        /// Every by-id read of `key` answers as for an id that names no key.
        async fn assert_key_missing(&self, who: &str, bearer: &str, key: Uuid) {
            for route in KEY_ROUTES {
                let uri = |id: Uuid| route.replace("{}", &id.to_string());
                self.assert_like_missing(who, bearer, &uri(key), &uri(Uuid::new_v4()))
                    .await;
            }
        }

        async fn assert_like_missing(&self, who: &str, bearer: &str, uri: &str, missing: &str) {
            let got = self.get(bearer, uri).await;
            let want = self.get(bearer, missing).await;
            assert_eq!(want.0, StatusCode::NOT_FOUND, "{who}: control {missing}");
            assert_eq!(
                (got.0, String::from_utf8_lossy(&got.1)),
                (want.0, String::from_utf8_lossy(&want.1)),
                "{who}: GET {uri} must answer exactly like {missing}"
            );
        }

        async fn teardown(self) {
            let keys = [
                self.hidden_key,
                self.open_key,
                self.shared_key,
                self.unused_key,
            ];
            let users = [self.reader, self.outsider, self.admin];
            for (sql, ids) in [
                (
                    "DELETE FROM repository_signing_config WHERE signing_key_id = ANY($1)",
                    &keys[..],
                ),
                ("DELETE FROM signing_keys WHERE id = ANY($1)", &keys[..]),
                ("DELETE FROM api_tokens WHERE user_id = ANY($1)", &users[..]),
            ] {
                let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                    .bind(ids)
                    .execute(&self.pool)
                    .await;
            }
            tdh::cleanup(&self.pool, self.hidden, self.reader).await;
            tdh::cleanup(&self.pool, self.second, self.outsider).await;
            tdh::cleanup(&self.pool, self.open, self.admin).await;
        }
    }

    #[tokio::test]
    async fn the_key_list_holds_only_keys_the_caller_can_see() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let reader = rig.session(rig.reader).await;
        let outsider = rig.session(rig.outsider).await;
        assert_eq!(
            rig.listed("reader", &reader, "").await,
            [rig.hidden_key, rig.open_key, rig.shared_key]
        );
        assert_eq!(
            rig.listed("outsider", &outsider, "").await,
            [rig.open_key],
            "a user without a grant sees the key of the public repository only"
        );
        rig.teardown().await;
    }

    /// The filter answers a hidden repository as it answers an unknown one:
    /// with the empty list.
    #[tokio::test]
    async fn the_repository_filter_hides_an_unreadable_repository() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let outsider = rig.session(rig.outsider).await;
        let by_repo = |id: Uuid| format!("?repository_id={id}");
        let uri = |id: Uuid| format!("/api/v1/signing/keys{}", by_repo(id));
        let hidden = rig.get(&outsider, &uri(rig.hidden)).await;
        let missing = rig.get(&outsider, &uri(Uuid::new_v4())).await;
        assert_eq!(missing.0, StatusCode::OK);
        assert_eq!(hidden, missing, "hidden and unknown must read alike");

        let reader = rig.session(rig.reader).await;
        assert_eq!(
            rig.listed("reader", &reader, &by_repo(rig.hidden)).await,
            [rig.hidden_key]
        );
        assert_eq!(
            rig.listed("outsider", &outsider, &by_repo(rig.open)).await,
            [rig.open_key]
        );
        rig.teardown().await;
    }

    #[tokio::test]
    async fn an_unreadable_key_answers_like_a_missing_one() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let outsider = rig.session(rig.outsider).await;
        let reader = rig.session(rig.reader).await;
        for key in [rig.hidden_key, rig.shared_key, rig.unused_key] {
            rig.assert_key_missing("outsider", &outsider, key).await;
        }
        rig.assert_key_missing("reader", &reader, rig.unused_key)
            .await;
        rig.teardown().await;
    }

    #[tokio::test]
    async fn the_public_key_of_an_unreadable_repository_is_hidden() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let outsider = rig.session(rig.outsider).await;
        let uri = |id: Uuid| format!("/api/v1/signing/repositories/{id}/public-key");
        // One repository with a key and, once its config is gone, one without.
        rig.assert_like_missing(
            "outsider",
            &outsider,
            &uri(rig.hidden),
            &uri(Uuid::new_v4()),
        )
        .await;
        sqlx::query("DELETE FROM repository_signing_config WHERE repository_id = $1")
            .bind(rig.hidden)
            .execute(&rig.pool)
            .await
            .expect("drop the config");
        rig.assert_like_missing(
            "outsider",
            &outsider,
            &uri(rig.hidden),
            &uri(Uuid::new_v4()),
        )
        .await;

        // A reader is still told that the repository has no key.
        let reader = rig.session(rig.reader).await;
        let (status, body) = rig.get(&reader, &uri(rig.hidden)).await;
        let text = String::from_utf8_lossy(&body);
        assert_eq!(status, StatusCode::NOT_FOUND, "{text}");
        assert!(text.contains("No active signing key"), "{text}");
        rig.teardown().await;
    }

    /// The control: nobody who may read a key loses it.
    #[tokio::test]
    async fn readers_and_signing_admins_keep_their_keys() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let reader = rig.session(rig.reader).await;
        let outsider = rig.session(rig.outsider).await;
        let admin = rig.session(rig.admin).await;
        let every = [rig.hidden_key, rig.open_key, rig.shared_key, rig.unused_key];
        for key in &every[..3] {
            rig.assert_key_served("reader", &reader, *key).await;
        }
        rig.assert_key_served("outsider", &outsider, rig.open_key)
            .await;
        for key in every {
            rig.assert_key_served("admin", &admin, key).await;
        }
        assert_eq!(rig.listed("admin", &admin, "").await, every);
        for (who, bearer, repo, key) in [
            ("reader", &reader, rig.hidden, rig.hidden_key),
            ("reader", &reader, rig.second, rig.shared_key),
            ("outsider", &outsider, rig.open, rig.open_key),
            ("admin", &admin, rig.hidden, rig.hidden_key),
        ] {
            let uri = format!("/api/v1/signing/repositories/{repo}/public-key");
            let (status, body) = rig.get(bearer, &uri).await;
            assert_eq!(status, StatusCode::OK, "{who}: GET {uri}");
            assert_eq!(body, format!("pem-{key}"), "{who}: GET {uri}");
        }
        rig.teardown().await;
    }

    /// A token restricted to `second` does not reach the keys of `hidden`,
    /// which its owner reads. It keeps the key that signs for `second` and,
    /// by id, that of a public repository.
    #[tokio::test]
    async fn a_repository_restricted_token_sees_the_keys_of_its_repositories() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let token = rig.token(rig.reader, READ, Some(&[rig.second])).await;
        assert_eq!(rig.listed("token", &token, "").await, [rig.shared_key]);
        for key in [rig.hidden_key, rig.unused_key] {
            rig.assert_key_missing("token", &token, key).await;
        }
        for key in [rig.shared_key, rig.open_key] {
            rig.assert_key_served("token", &token, key).await;
        }
        let uri = |id: Uuid| format!("/api/v1/signing/repositories/{id}/public-key");
        rig.assert_like_missing("token", &token, &uri(rig.hidden), &uri(Uuid::new_v4()))
            .await;

        // An administrator's token restricted to a repository is no signing
        // administrator.
        let admin = rig.token(rig.admin, &["admin"], Some(&[rig.second])).await;
        for key in [rig.hidden_key, rig.unused_key] {
            rig.assert_key_missing("restricted admin", &admin, key)
                .await;
        }
        let seen = rig.listed("restricted admin", &admin, "").await;
        assert!(
            !seen.contains(&rig.hidden_key) && !seen.contains(&rig.unused_key),
            "restricted admin: {seen:?}"
        );
        rig.teardown().await;
    }

    /// Two repositories nobody holds a grant on. A shared key that signs for a
    /// public one is read by a token restricted to another repository, and the
    /// key of an internal one by any signed-in user but not by that token.
    #[tokio::test]
    async fn keys_of_public_and_internal_repositories_need_no_grant() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let (public, _, _) = tdh::create_repo(&rig.pool, "local", "generic").await;
        let (internal, _, _) = tdh::create_repo(&rig.pool, "local", "generic").await;
        for (repo, visibility) in [(public, "public"), (internal, "internal")] {
            sqlx::query(
                "UPDATE repositories SET visibility = $2::text::repository_visibility, \
                 is_public = ($2::text = 'public') WHERE id = $1",
            )
            .bind(repo)
            .bind(visibility)
            .execute(&rig.pool)
            .await
            .expect("set the visibility");
        }
        let public_key = seed_key(&rig.pool, None).await;
        let internal_key = seed_key(&rig.pool, Some(internal)).await;
        sign_with(&rig.pool, public, public_key).await;

        let outsider = rig.session(rig.outsider).await;
        let token = rig.token(rig.reader, READ, Some(&[rig.second])).await;
        for (who, bearer, key) in [
            ("outsider", &outsider, public_key),
            ("outsider", &outsider, internal_key),
            ("restricted token", &token, public_key),
        ] {
            rig.assert_key_served(who, bearer, key).await;
        }
        rig.assert_key_missing("restricted token", &token, internal_key)
            .await;
        // The filter names the public repository, so the token's own
        // restriction does not leave its key out.
        let of_open = format!("?repository_id={}", rig.open);
        assert_eq!(
            rig.listed("restricted token", &token, &of_open).await,
            [rig.open_key]
        );

        for sql in [
            "DELETE FROM repository_signing_config WHERE signing_key_id = ANY($1)",
            "DELETE FROM signing_keys WHERE id = ANY($1)",
        ] {
            let _ = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(&[public_key, internal_key][..])
                .execute(&rig.pool)
                .await;
        }
        for repo in [public, internal] {
            let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
                .bind(repo)
                .execute(&rig.pool)
                .await;
        }
        rig.teardown().await;
    }

    /// A token whose scopes read neither artifacts nor repositories sees what
    /// an anonymous caller sees of a repository: the public ones.
    #[tokio::test]
    async fn a_token_without_a_read_scope_sees_public_keys_only() {
        let Some(pool) = tdh::try_pool().await else {
            return;
        };
        let rig = Rig::new(pool).await;
        let token = rig.token(rig.reader, &["delete:artifacts"], None).await;
        assert_eq!(rig.listed("token", &token, "").await, [rig.open_key]);
        for key in [rig.hidden_key, rig.shared_key] {
            rig.assert_key_missing("token", &token, key).await;
        }
        rig.assert_key_served("token", &token, rig.open_key).await;
        rig.teardown().await;
    }
}
