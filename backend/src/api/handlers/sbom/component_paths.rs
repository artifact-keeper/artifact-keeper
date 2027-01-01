//! Repository-scoped reverse lookup for hosted component evidence.

use axum::{
    body::Bytes,
    extract::{Query, State},
    Extension, Json,
};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::types::Json as DbJson;
use utoipa::{IntoParams, ToSchema};
use uuid::Uuid;

use super::{readable_repo_scope, require_repo_visibility, write_sbom_audit};
use crate::api::handlers::repositories::require_repo_admin;
use crate::api::middleware::auth::{AuthExtension, WRITE_ARTIFACTS_SCOPE};
use crate::api::SharedState;
use crate::error::{AppError, Result};
use crate::models::repository::RepositoryVisibility;
use crate::services::audit_service::AuditAction;
use crate::services::component_paths::{identity, Component, Explanation, Graph, Source};
use crate::services::environment_lock;

#[derive(Deserialize, IntoParams)]
pub(super) struct IndexEvidence {
    artifact_id: Uuid,
    /// Lowercase hex SHA-256 of the artifact this evidence describes.
    checksum_sha256: String,
    source: Source,
}

#[derive(Serialize, ToSchema)]
pub(super) struct IndexedComponentEvidence {
    evidence_id: Uuid,
    indexed_at: DateTime<Utc>,
    identities: usize,
}

/// Index operator-supplied evidence. Requires repository administration and
/// a token with write:artifacts. A submission replaces only the same source
/// for this artifact. It never supplies a scan verdict or a signed SBOM.
#[utoipa::path(
    post, path = "/component-paths", context_path = "/api/v1/sbom", tag = "sbom",
    params(IndexEvidence),
    request_body(content = Object, description = "CycloneDX JSON or package-lock.json, up to 2 MiB"),
    responses(
        (status = 200, description = "Evidence indexed", body = IndexedComponentEvidence),
        (status = 400, description = "Unsupported or invalid evidence"),
        (status = 403, description = "Repository admin and write scope required"),
        (status = 404, description = "No accessible, supported hosted artifact"),
        (status = 409, description = "The artifact digest has changed"),
        (status = 413, description = "Evidence too large"),
    ), security(("bearer_auth" = []))
)]
pub(super) async fn index_component_paths(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<IndexEvidence>,
    body: Bytes,
) -> Result<Json<IndexedComponentEvidence>> {
    auth.require_scope(WRITE_ARTIFACTS_SCOPE)?;
    // Both endpoints exclude MCP. Those versions require a separate serve
    // decision per artifact, which cannot be applied after pagination.
    let repo: Option<(Uuid, RepositoryVisibility)> = sqlx::query_as(
        "SELECT r.id, r.visibility FROM artifacts a JOIN repositories r ON r.id = a.repository_id
         WHERE a.id = $1 AND NOT a.is_deleted AND r.format <> 'mcp' AND r.repo_type IN ('local', 'staging') AND r.key NOT LIKE '~deleting~%'"
    ).bind(query.artifact_id).fetch_optional(&state.db).await?;
    let missing = "Hosted artifact not found";
    require_repo_visibility(&state.db, &auth, repo, missing).await?;
    let (repo_id, _) = repo.ok_or_else(|| AppError::NotFound(missing.into()))?;
    require_repo_admin(&auth, repo_id, &state.permission_service).await?;

    let source = query.source;
    let normalized = query.checksum_sha256.to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(AppError::Validation(
            "Expected a 64-digit SHA-256 checksum".into(),
        ));
    }
    let digest = normalized.clone();
    let (graph, keys) =
        environment_lock::run_lockfile_job(move || Graph::parse(source, &body, &digest)).await?;
    // Check and lock the selected revision in the write statement. The
    // graph is never implicitly stamped with a digest read after parsing.
    let (evidence_id, indexed_at): (Uuid, DateTime<Utc>) = sqlx::query_as(
        "INSERT INTO component_path_evidence
            (artifact_id, repository_id, checksum_sha256, source, submitted_by, identities, graph)
         SELECT a.id, a.repository_id, LOWER(a.checksum_sha256), $4, $5, $6, $7
         FROM artifacts a WHERE a.id = $1 AND a.repository_id = $2
            AND LOWER(a.checksum_sha256) = $3 AND NOT a.is_deleted FOR SHARE
         ON CONFLICT (artifact_id, source) DO UPDATE SET
            id = EXCLUDED.id, repository_id = EXCLUDED.repository_id,
            checksum_sha256 = EXCLUDED.checksum_sha256, submitted_by = EXCLUDED.submitted_by,
            indexed_at = EXCLUDED.indexed_at, identities = EXCLUDED.identities, graph = EXCLUDED.graph
         RETURNING id, indexed_at"
    ).bind(query.artifact_id).bind(repo_id).bind(&normalized)
        .bind(source.label()).bind(auth.user_id).bind(&keys).bind(DbJson(graph))
        .fetch_optional(&state.db).await?
        .ok_or_else(|| AppError::Conflict("Artifact revision differs from submitted SHA-256".into()))?;
    write_sbom_audit(
        &state,
        AuditAction::SbomGenerated,
        auth.user_id,
        query.artifact_id,
        serde_json::json!({"component_evidence_id": evidence_id, "source": source.label(),
            "checksum_sha256": normalized, "repository_id": repo_id, "operator_supplied": true}),
    )
    .await;
    Ok(Json(IndexedComponentEvidence {
        evidence_id,
        indexed_at,
        identities: keys.len(),
    }))
}

#[derive(Deserialize, IntoParams)]
pub(super) struct ComponentLookup {
    name: String,
    version: String,
    repository_id: Option<Uuid>,
    /// Evidence rows to skip, from the previous page's next_offset.
    offset: Option<u32>,
}

#[derive(sqlx::FromRow)]
struct EvidenceRow {
    repository_id: Uuid,
    artifact_id: Uuid,
    path: String,
    evidence_id: Uuid,
    indexed_at: DateTime<Utc>,
    checksum_sha256: Option<String>,
    source: String,
    graph: Option<DbJson<Graph>>,
    purl: Option<String>,
}

#[derive(Serialize, ToSchema)]
struct ComponentEvidence {
    repository_id: Uuid,
    artifact_id: Uuid,
    path: String,
    evidence_id: Uuid,
    indexed_at: DateTime<Utc>,
    /// Null for legacy inventories without a unique hashed subject.
    /// These prove document membership only.
    checksum_sha256: Option<String>,
    source: String,
    operator_supplied: bool,
    explanation: Explanation,
}

#[derive(Serialize, ToSchema)]
pub(super) struct ComponentPathPage {
    items: Vec<ComponentEvidence>,
    next_offset: Option<u64>,
    coverage: &'static str,
}

const PAGE_SIZE: usize = 4;

/// Explain exact name and version matches. Restricted to hosted non-MCP
/// artifacts with imported evidence or stored SBOM components. Evidence
/// sources are separate rows, not a count of artifacts or downloads.
#[utoipa::path(
    get, path = "/component-paths", context_path = "/api/v1/sbom", tag = "sbom",
    params(ComponentLookup),
    responses(
        (status = 200, description = "Scoped evidence rows", body = ComponentPathPage),
        (status = 400, description = "Invalid component name or version"),
    ), security(("bearer_auth" = []))
)]
pub(super) async fn lookup_component_paths(
    State(state): State<SharedState>,
    Extension(auth): Extension<AuthExtension>,
    Query(query): Query<ComponentLookup>,
) -> Result<Json<ComponentPathPage>> {
    let key = identity(&query.name, &query.version)?;
    let scope = readable_repo_scope(&state.db, &auth).await?;
    let offset = i64::from(query.offset.unwrap_or_default());
    // Resolve locations through the evidence's own artifact AND repository.
    // Apply scope before the page and load graphs only for returned IDs.
    let mut rows: Vec<EvidenceRow> = sqlx::query_as(
        r#"WITH candidates AS (
            SELECT e.artifact_id, e.repository_id, e.id AS evidence_id,
                   e.checksum_sha256, e.source, e.indexed_at, NULL::text AS purl, e.id AS row_id
            FROM component_path_evidence e WHERE e.identities @> ARRAY[$1::text]
            UNION ALL
            -- Bind only the document subject. Legacy SPDX inventories
            -- describe every package, and package order carries no meaning.
            SELECT d.artifact_id, d.repository_id, d.id,
                   LOWER(CASE d.format
                     WHEN 'cyclonedx' THEN jsonb_path_query_first(d.content,
                         '$.metadata.component.hashes[*] ? (@.alg == "SHA-256").content')
                     WHEN 'spdx' THEN CASE WHEN subject.id IS NOT NULL THEN jsonb_path_query_first(d.content,
                         '$.packages[*] ? (@.SPDXID == $subject).checksums[*] ? (@.algorithm == "SHA256").checksumValue',
                         jsonb_build_object('subject', subject.id)) END
                   END #>> '{}'),
                   'stored_sbom', d.generated_at, c.purl, c.id
            FROM sbom_components c JOIN sbom_documents d ON d.id = c.sbom_id
            LEFT JOIN LATERAL (
                SELECT refs->0 AS id
                FROM jsonb_path_query_array(d.content,
                    '$.relationships[*] ? (@.spdxElementId == "SPDXRef-DOCUMENT" && @.relationshipType == "DESCRIBES").relatedSpdxElement') refs
                WHERE jsonb_array_length(refs) = 1 AND jsonb_typeof(refs->0) = 'string'
                  -- The legacy generator described all dependencies even
                  -- when its anonymous inventory contained just one.
                  AND NOT (COALESCE(d.content->>'name', '') = 'artifact-sbom'
                           AND jsonb_path_exists(d.content, '$.packages[1]') IS FALSE)
            ) subject ON d.format = 'spdx'
            WHERE c.name = $2 AND c.version = $3
         ), page AS MATERIALIZED (
            SELECT c.*, a.path FROM candidates c
            JOIN artifacts a ON a.id = c.artifact_id AND a.repository_id = c.repository_id
            JOIN repositories r ON r.id = c.repository_id
            WHERE NOT a.is_deleted AND r.key NOT LIKE '~deleting~%' AND r.format <> 'mcp' AND r.repo_type IN ('local', 'staging')
              AND (c.checksum_sha256 IS NULL OR c.checksum_sha256 = LOWER(a.checksum_sha256))
              AND ($4::uuid[] IS NULL OR c.repository_id = ANY($4))
              AND ($5::uuid IS NULL OR c.repository_id = $5)
            ORDER BY c.artifact_id, c.source, c.row_id LIMIT $6 OFFSET $7
         )
         SELECT p.*, e.graph FROM page p
         LEFT JOIN component_path_evidence e ON e.id = p.evidence_id AND p.source <> 'stored_sbom'
         ORDER BY p.artifact_id, p.source, p.row_id"#
    ).bind(key).bind(&query.name).bind(&query.version)
        .bind(scope.as_allowed_repo_ids()).bind(query.repository_id)
        .bind(PAGE_SIZE as i64 + 1).bind(offset).fetch_all(&state.db).await?;
    let next_offset = (rows.len() > PAGE_SIZE).then_some(offset as u64 + PAGE_SIZE as u64);
    rows.truncate(PAGE_SIZE);
    let mut items = Vec::new();
    for row in rows {
        let operator_supplied = row.graph.is_some();
        let explanation = match row.graph {
            Some(graph) => graph.explain(&query.name, &query.version),
            None => Explanation::flat(Component {
                name: query.name.clone(),
                version: Some(query.version.clone()),
                purl: row.purl,
            }),
        };
        items.push(ComponentEvidence {
            repository_id: row.repository_id,
            artifact_id: row.artifact_id,
            path: row.path,
            evidence_id: row.evidence_id,
            indexed_at: row.indexed_at,
            checksum_sha256: row.checksum_sha256,
            source: row.source,
            operator_supplied,
            explanation,
        });
    }
    Ok(Json(ComponentPathPage {
        items,
        next_offset,
        coverage: "hosted_non_mcp_imports_and_stored_sboms_only",
    }))
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handlers::test_db_helpers::{self as tdh, Fixture};
    use crate::models::access_scope::AccessScope;
    use axum::http::StatusCode;
    use serde_json::{json, Value};

    #[test]
    fn component_paths_openapi_describes_both_operations() {
        use utoipa::OpenApi;
        let spec = serde_json::to_value(super::super::SbomApiDoc::openapi()).unwrap();
        let route = &spec["paths"]["/api/v1/sbom/component-paths"];
        for method in ["get", "post"] {
            assert!(route[method].is_object(), "{method}");
        }
        let schemas = &spec["components"]["schemas"];
        for name in ["IndexedComponentEvidence", "ComponentPathPage", "Source"] {
            assert!(schemas[name].is_object(), "{name}");
        }
    }

    async fn seed(fx: &Fixture, path: &str, digest: &str) -> Uuid {
        tdh::seed_artifact_with_checksum(
            &fx.state,
            &fx.pool,
            &fx.repo_info("local", None),
            &format!("impact/{}", Uuid::new_v4()),
            path,
            "widget",
            "1.0",
            "application/octet-stream",
            Bytes::from_static(b"hosted"),
            fx.user_id,
            digest,
        )
        .await
    }

    fn router(fx: &Fixture, auth: AuthExtension) -> axum::Router {
        tdh::router_with_auth_ext(super::super::router(), fx.state.clone(), auth)
    }

    async fn lookup(app: axum::Router, uri: String) -> Value {
        let (status, bytes) = tdh::send(app, tdh::get(uri)).await;
        assert_eq!(status, StatusCode::OK, "{bytes:?}");
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn stored_sboms_follow_the_subject_digest_across_overwrites() {
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let name = format!("dep-{}", Uuid::new_v4());
        let digest = "a".repeat(64);
        let other = "b".repeat(64);
        let id = seed(&fx, "subject", &digest).await;
        let cdx = json!({
            "metadata":{"component":{"name":"widget","version":"1.0",
                "hashes":[{"alg":"SHA-256","content":digest.to_uppercase()}]}},
            "components":[{"name":name,"hashes":[{"alg":"SHA-256","content":other}]}]
        });
        let spdx = json!({
            "relationships":[{"spdxElementId":"SPDXRef-DOCUMENT",
                "relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-root"}],
            "packages":[
                {"SPDXID":"SPDXRef-dep","name":name,
                 "checksums":[{"algorithm":"SHA256","checksumValue":other}]},
                {"SPDXID":"SPDXRef-root","name":"widget","versionInfo":"1.0",
                 "checksums":[{"algorithm":"SHA256","checksumValue":digest}]}
            ]
        });
        for (format, version, content) in [("cyclonedx", "1.5", cdx), ("spdx", "2.3", spdx)] {
            sqlx::query(
                "WITH doc AS (
                    INSERT INTO sbom_documents
                        (artifact_id,repository_id,format,format_version,content,content_hash)
                    VALUES ($1,$2,$3,$4,$5,'test') RETURNING id
                 )
                 INSERT INTO sbom_components (sbom_id,name,version)
                 SELECT id,$6,'1' FROM doc",
            )
            .bind(id)
            .bind(fx.repo_id)
            .bind(format)
            .bind(version)
            .bind(content)
            .bind(&name)
            .execute(&fx.pool)
            .await
            .unwrap();
        }
        let app = router(&fx, tdh::admin_auth(fx.user_id, &fx.username));
        let uri = format!("/component-paths?name={name}&version=1");
        let page = lookup(app.clone(), uri.clone()).await;
        let items = page["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        for item in items {
            assert_eq!(item["checksum_sha256"], digest);
            assert_eq!(item["operator_supplied"], false);
        }
        sqlx::query("UPDATE artifacts SET checksum_sha256=$2 WHERE id=$1")
            .bind(id)
            .bind(other)
            .execute(&fx.pool)
            .await
            .unwrap();
        assert_eq!(lookup(app.clone(), uri.clone()).await["items"], json!([]));

        // The previous generator described every dependency. A lone
        // dependency hash must not be interpreted as the artifact hash.
        let legacy = json!({
            "name":"artifact-sbom",
            "relationships":[{"spdxElementId":"SPDXRef-DOCUMENT",
                "relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-dep"}],
            "packages":[{"SPDXID":"SPDXRef-dep","name":name,
                "checksums":[{"algorithm":"SHA256","checksumValue":digest}]}]
        });
        sqlx::query("UPDATE sbom_documents SET content=$2 WHERE artifact_id=$1 AND format='spdx'")
            .bind(id)
            .bind(legacy)
            .execute(&fx.pool)
            .await
            .unwrap();
        let legacy = lookup(app, uri).await;
        assert_eq!(legacy["items"].as_array().unwrap().len(), 1);
        assert!(legacy["items"][0]["checksum_sha256"].is_null());
        fx.teardown().await;
    }

    #[tokio::test]
    async fn imports_are_digest_bound_scoped_and_separate_from_flat_sboms() {
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let hidden = Fixture::setup("local", "generic").await.unwrap();
        let name = format!("impact-{}", Uuid::new_v4());
        let digest = "a".repeat(64);
        let id = seed(&fx, "visible", &digest.to_ascii_uppercase()).await;
        let hidden_id = seed(&hidden, "secret", &digest).await;
        let body = json!({
            "bomFormat":"CycloneDX",
            "metadata":{"component":{"name":"image","bom-ref":"root"}},
            "components":[{"name":"app","version":"2","bom-ref":"app","components":[
                {"name":name,"version":"1","bom-ref":"lib"}]}],
            "dependencies":[{"ref":"root","dependsOn":["app","lib"]}]
        });
        let import = |artifact: Uuid, sha: &str| {
            tdh::post(
            format!("/component-paths?source=observed_cyclonedx&artifact_id={artifact}&checksum_sha256={sha}"),
            "application/json",Bytes::from(body.to_string()))
        };
        let admin = tdh::admin_auth(fx.user_id, &fx.username);
        let member = tdh::make_auth(fx.user_id, &fx.username);
        let mut token = admin.clone();
        token.is_api_token = true;
        token.scopes = Some(vec!["read:artifacts".into()]);
        token.allowed_repo_ids = AccessScope::Restricted(vec![fx.repo_id]);
        for denied in [token.clone(), member.clone()] {
            assert_eq!(
                tdh::send(router(&fx, denied), import(id, &digest)).await.0,
                StatusCode::FORBIDDEN
            );
        }
        let mut writer = token.clone();
        writer.scopes = Some(vec![WRITE_ARTIFACTS_SCOPE.into()]);
        assert_eq!(
            tdh::send(router(&fx, writer), import(hidden_id, &digest))
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            tdh::send(router(&fx, admin.clone()), import(id, &"b".repeat(64)))
                .await
                .0,
            StatusCode::CONFLICT
        );
        assert_eq!(
            tdh::send(router(&fx, admin.clone()), import(id, "invalid"))
                .await
                .0,
            StatusCode::BAD_REQUEST
        );
        for artifact in [id, id, hidden_id] {
            let (status, bytes) =
                tdh::send(router(&fx, admin.clone()), import(artifact, &digest)).await;
            assert_eq!(status, StatusCode::OK, "{bytes:?}");
            let result: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(result["identities"], 2);
        }
        let uri = format!("/component-paths?name={name}&version=1");
        let all = lookup(router(&fx, admin.clone()), uri.clone()).await;
        assert_eq!(all["items"].as_array().unwrap().len(), 2);
        for reader in [token.clone(), member] {
            let page = lookup(router(&fx, reader), uri.clone()).await;
            assert_eq!(page["items"].as_array().unwrap().len(), 1);
            let row = &page["items"][0];
            assert_eq!(row["artifact_id"], id.to_string());
            assert_eq!(row["checksum_sha256"], digest);
            assert_eq!(row["source"], "observed_cyclonedx");
            assert_eq!(row["operator_supplied"], true);
            assert_eq!(row["explanation"]["paths"].as_array().unwrap().len(), 2);
            assert!(!page.to_string().contains("secret"));
        }
        let hidden_only = lookup(
            router(&fx, token.clone()),
            format!("{uri}&repository_id={}", hidden.repo_id),
        )
        .await;
        assert_eq!(hidden_only["items"], json!([]));
        sqlx::query("UPDATE artifacts SET checksum_sha256=$2 WHERE id=$1")
            .bind(id)
            .bind("b".repeat(64))
            .execute(&fx.pool)
            .await
            .unwrap();
        assert_eq!(
            lookup(router(&fx, token.clone()), uri.clone()).await["items"],
            json!([])
        );

        let sbom: Uuid = sqlx::query_scalar(
            "INSERT INTO sbom_documents (artifact_id,repository_id,format,format_version,content,content_hash)
             VALUES ($1,$2,'cyclonedx','1.5','{}','test') RETURNING id"
        ).bind(id).bind(fx.repo_id).fetch_one(&fx.pool).await.unwrap();
        sqlx::query("INSERT INTO sbom_components (sbom_id,name,version,purl) VALUES ($1,$2,'1','pkg:npm/demo@1')")
            .bind(sbom).bind(&name).execute(&fx.pool).await.unwrap();
        let page = lookup(router(&fx, token), uri).await;
        let flat = &page["items"][0];
        assert_eq!(flat["source"], "stored_sbom");
        assert_eq!(flat["evidence_id"], sbom.to_string());
        assert!(flat["checksum_sha256"].is_null());
        assert_eq!(flat["explanation"]["paths"], json!([]));
        assert_eq!(flat["explanation"]["missing_edges"], true);
        hidden.teardown().await;
        fx.teardown().await;
    }

    #[tokio::test]
    async fn npm_imports_are_paginated_and_hidden_when_soft_deleted() {
        let Some(fx) = Fixture::setup("local", "generic").await else {
            return;
        };
        let digest = "c".repeat(64);
        let name = format!("impact-{}", Uuid::new_v4());
        let admin = tdh::admin_auth(fx.user_id, &fx.username);
        let app = router(&fx, admin);
        let body = json!({"lockfileVersion":3,"packages":{
            "":{"dependencies":{(name.clone()):"1"}},
            (format!("node_modules/{name}")):{"version":"1"}
        }});
        for n in 0..=PAGE_SIZE {
            let id = seed(&fx, &format!("file-{n}"), &digest).await;
            let (status,bytes) = tdh::send(app.clone(), tdh::post(
                format!("/component-paths?source=npm_lock&artifact_id={id}&checksum_sha256={digest}"),
                "application/json",Bytes::from(body.to_string()))).await;
            assert_eq!(status, StatusCode::OK, "{bytes:?}");
        }
        let uri = format!("/component-paths?name={name}&version=1");
        let first = lookup(app.clone(), uri.clone()).await;
        assert_eq!(first["items"].as_array().unwrap().len(), PAGE_SIZE);
        assert_eq!(first["next_offset"], PAGE_SIZE);
        let last = lookup(app.clone(), format!("{uri}&offset={PAGE_SIZE}")).await;
        assert_eq!(last["items"].as_array().unwrap().len(), 1);
        assert!(last["next_offset"].is_null());
        let row = &last["items"][0];
        assert_eq!(row["source"], "npm_lock");
        assert_eq!(row["explanation"]["paths"][0][0]["relationship"], "runtime");
        assert!(first["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(|other| other["artifact_id"] != row["artifact_id"]));
        sqlx::query("UPDATE artifacts SET is_deleted=true WHERE repository_id=$1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();
        assert_eq!(lookup(app, uri).await["items"], json!([]));
        fx.teardown().await;
    }
}
