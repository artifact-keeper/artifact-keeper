//! Dependencies held by another registry, for hosted Protobuf repositories
//! (#6010).
//!
//! A module pushed here may depend on modules that live on a second registry,
//! typically `buf.build/bufbuild/protovalidate` or
//! `buf.build/googleapis/googleapis`. The buf CLI then pushes over v1beta1's
//! `Upload` and names each dependency by `{commit_id, registry}`
//! (`bufmoduleapi/uploader.go`). The request carries no dependency digests, yet
//! the b5 of the commit being pushed covers the b5 of every dependency, so the
//! dependency's b5 has to come from the registry that holds it.
//!
//! That registry is reached only through a Remote Protobuf repository an
//! administrator configured with it as `upstream_url` -- never through the
//! hostname a client wrote into a request -- and only through one the pusher
//! may see. The upstream's own `GraphService/GetGraph` answers the b5 of every
//! dependency and the edges among them in one call. The answer is recorded
//! with the commit (`externalGraph` in its metadata), next to the dependency
//! list its b5 was composed from, so serving the commit later never needs the
//! upstream again.
//!
//! A consumer's `buf dep update` asks this registry's v1 `GetGraph` for the
//! module; the recorded commits are answered there, tagged with their registry
//! in `registry_commit_ids`, which is how the CLI learns to fetch them from
//! that registry (`bufmoduleapi/convert.go`, `v1ProtoGraphToV1Beta1ProtoGraph`).

use std::collections::{BTreeMap, BTreeSet};

use axum::http::header::{HeaderMap, HeaderValue, CONTENT_TYPE};
use axum::http::StatusCode;
use axum::response::Response;
use bytes::Bytes;
use prost::Message;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use uuid::Uuid;

use super::protobuf::connect_error;
use super::protobuf_wire::proto::v1 as pb1;
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;

/// The metadata key a commit's foreign dependency graph is recorded under.
pub(crate) const METADATA_KEY: &str = "externalGraph";

/// The upstream RPC that resolves foreign dependency commits.
const GET_GRAPH_RPC: &str = "buf.registry.module.v1.GraphService/GetGraph";

/// One commit held by another registry, as that registry described it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExternalCommit {
    pub id: String,
    pub registry: String,
    pub owner_id: String,
    pub module_id: String,
    /// `b5:<hex>`, the same textual form the hosted commits record.
    pub b5_digest: String,
    #[serde(default)]
    pub create_time_seconds: i64,
    #[serde(default)]
    pub create_time_nanos: i32,
    #[serde(default)]
    pub created_by_user_id: String,
    #[serde(default)]
    pub source_control_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExternalEdge {
    pub from_commit_id: String,
    pub to_commit_id: String,
}

/// The foreign part of a commit's dependency graph.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ExternalGraph {
    #[serde(default)]
    pub commits: Vec<ExternalCommit>,
    #[serde(default)]
    pub edges: Vec<ExternalEdge>,
}

impl ExternalGraph {
    pub fn is_empty(&self) -> bool {
        self.commits.is_empty() && self.edges.is_empty()
    }

    pub fn commit(&self, id: &str) -> Option<&ExternalCommit> {
        self.commits.iter().find(|c| c.id == id)
    }

    /// The graph recorded in a commit's metadata; empty when there is none.
    /// A malformed entry reads as empty, so the edge it would have explained
    /// is refused by name rather than answered half-built.
    pub fn from_metadata(metadata: Option<&serde_json::Value>) -> Self {
        metadata
            .and_then(|m| m.get(METADATA_KEY))
            .and_then(|g| serde_json::from_value(g.clone()).ok())
            .unwrap_or_default()
    }

    pub fn to_metadata(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or(serde_json::Value::Null)
    }

    /// Union with `other`: a commit is kept once by id, an edge once by pair.
    pub fn merge(&mut self, other: ExternalGraph) {
        let mut seen: BTreeSet<String> = self.commits.iter().map(|c| c.id.clone()).collect();
        for commit in other.commits {
            if seen.insert(commit.id.clone()) {
                self.commits.push(commit);
            }
        }
        let mut edges: BTreeSet<ExternalEdge> = self.edges.drain(..).collect();
        edges.extend(other.edges);
        self.edges = edges.into_iter().collect();
    }

    /// The registries other than `own` that commits are tagged with.
    pub fn other_registries(&self, own: &str) -> BTreeSet<String> {
        self.commits
            .iter()
            .filter(|c| c.registry != own)
            .map(|c| c.registry.clone())
            .collect()
    }

    /// Read an upstream v1 graph. Commits the upstream itself tagged with a
    /// third registry keep that tag; every other commit is `registry`'s.
    pub fn from_pb(graph: pb1::Graph, registry: &str) -> Result<Self, String> {
        let tagged: BTreeMap<String, String> = graph
            .registry_commit_ids
            .into_iter()
            .map(|r| (r.commit_id, r.registry))
            .collect();
        let mut commits = Vec::with_capacity(graph.commits.len());
        for commit in graph.commits {
            let digest = commit
                .digest
                .ok_or_else(|| format!("commit {} has no digest", commit.id))?;
            let b5_digest = b5_text(&digest).map_err(|e| format!("commit {}: {e}", commit.id))?;
            let (create_time_seconds, create_time_nanos) = commit
                .create_time
                .map(|t| (t.seconds, t.nanos))
                .unwrap_or_default();
            let registry = tagged
                .get(&commit.id)
                .cloned()
                .unwrap_or_else(|| registry.to_string());
            commits.push(ExternalCommit {
                id: commit.id,
                registry,
                owner_id: commit.owner_id,
                module_id: commit.module_id,
                b5_digest,
                create_time_seconds,
                create_time_nanos,
                created_by_user_id: commit.created_by_user_id,
                source_control_url: commit.source_control_url,
            });
        }
        let edges = graph
            .edges
            .into_iter()
            .filter_map(|e| {
                Some(ExternalEdge {
                    from_commit_id: e.from_node?.commit_id,
                    to_commit_id: e.to_node?.commit_id,
                })
            })
            .collect();
        Ok(ExternalGraph { commits, edges })
    }
}

impl ExternalCommit {
    pub fn to_pb(&self) -> Result<pb1::Commit, Response> {
        Ok(pb1::Commit {
            id: self.id.clone(),
            create_time: Some(prost_types::Timestamp {
                seconds: self.create_time_seconds,
                nanos: self.create_time_nanos,
            }),
            owner_id: self.owner_id.clone(),
            module_id: self.module_id.clone(),
            digest: Some(pb1::Digest {
                r#type: pb1::DigestType::B5 as i32,
                value: super::protobuf_wire::b5_bytes(&self.b5_digest)?,
            }),
            created_by_user_id: self.created_by_user_id.clone(),
            source_control_url: self.source_control_url.clone(),
        })
    }
}

/// A v1 `Digest` as the `b5:<hex>` text hosted commits record.
fn b5_text(digest: &pb1::Digest) -> Result<String, String> {
    if digest.r#type != pb1::DigestType::B5 as i32 {
        return Err(format!("digest type {} is not b5", digest.r#type));
    }
    if digest.value.len() != 64 {
        return Err(format!(
            "b5 digest is {} bytes, expected 64",
            digest.value.len()
        ));
    }
    Ok(format!("b5:{}", hex::encode(&digest.value)))
}

/// The registry name the buf CLI would write for a repository whose upstream
/// is `upstream_url`: the URL's host, with the port only when it is not the
/// scheme's default. `None` for a URL that names no host.
pub(crate) fn registry_of_upstream(upstream_url: &str) -> Option<String> {
    let url = url::Url::parse(upstream_url.trim()).ok()?;
    let host = url.host_str()?.to_ascii_lowercase();
    Some(match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host,
    })
}

/// Dependency commit ids grouped by the registry the client said holds them.
/// Ids the client gave no registry for are left out: they can only be this
/// repository's own commits.
pub(crate) fn group_by_registry(
    commit_ids: &[String],
    registries: &BTreeMap<String, String>,
) -> BTreeMap<String, Vec<String>> {
    let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for id in commit_ids {
        if let Some(registry) = registries.get(id).filter(|r| !r.trim().is_empty()) {
            grouped
                .entry(registry.trim().to_ascii_lowercase())
                .or_default()
                .push(id.clone());
        }
    }
    grouped
}

/// Resolve dependency commits held by other registries through the Remote
/// Protobuf repositories configured for them.
///
/// Returns every foreign commit and edge the upstreams answered. A registry
/// with no matching remote repository contributes nothing, so its commits stay
/// unresolved for the caller to name. A configured upstream that fails, or answers without one
/// of the requested commits, is an error naming that registry: the push
/// cannot be given a correct b5, and saying why beats a generic refusal.
pub(crate) async fn resolve(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    commit_ids: &[String],
    registries: &BTreeMap<String, String>,
) -> Result<ExternalGraph, Response> {
    let mut resolved = ExternalGraph::default();
    for (registry, ids) in group_by_registry(commit_ids, registries) {
        let remotes = remote_repos_for_registry(state, auth, &registry).await?;
        if remotes.is_empty() {
            continue;
        }
        let mut last_err = None;
        let mut graph = None;
        for (repo_id, upstream) in &remotes {
            match fetch_graph(state, *repo_id, upstream, &registry, &ids).await {
                Ok(g) => {
                    graph = Some(g);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let Some(graph) = graph else {
            return Err(last_err.expect("at least one remote was tried"));
        };
        if let Some(missing) = ids.iter().find(|id| graph.commit(id).is_none()) {
            return Err(connect_error(
                StatusCode::BAD_GATEWAY,
                "unavailable",
                &format!(
                    "registry '{registry}' answered the dependency graph without commit \
                     '{missing}'"
                ),
            ));
        }
        // A consumer's buf CLI connects to every registry the graph names, so
        // a tag the upstream chose is passed on only for a registry this
        // instance is configured to reach as well.
        for other in graph.other_registries(&registry) {
            if remote_repos_for_registry(state, auth, &other)
                .await?
                .is_empty()
            {
                return Err(connect_error(
                    StatusCode::BAD_GATEWAY,
                    "unavailable",
                    &format!(
                        "registry '{registry}' answered a dependency graph naming registry \
                         '{other}', which no remote protobuf repository here has as its \
                         upstream"
                    ),
                ));
            }
        }
        resolved.merge(graph);
    }
    Ok(resolved)
}

/// The Remote Protobuf repositories whose upstream is `registry`, as
/// `(id, upstream_url)`, limited to those `auth` may see, in key order.
async fn remote_repos_for_registry(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    registry: &str,
) -> Result<Vec<(Uuid, String)>, Response> {
    let rows = sqlx::query(
        r#"SELECT id, upstream_url
        FROM repositories
        WHERE format::text = 'protobuf'
          AND repo_type::text = 'remote'
          AND upstream_url IS NOT NULL
          AND key NOT LIKE '~deleting~%'
        ORDER BY key"#,
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| {
        connect_error(
            crate::api::handlers::db_status(&e),
            "internal",
            crate::api::handlers::db_err_message(&e),
        )
    })?;

    let matching: Vec<(Uuid, String)> = rows
        .into_iter()
        .map(|r| (r.get::<Uuid, _>("id"), r.get::<String, _>("upstream_url")))
        .filter(|(_, upstream)| registry_of_upstream(upstream).as_deref() == Some(registry))
        .collect();
    if matching.is_empty() {
        return Ok(matching);
    }

    let ids: Vec<Uuid> = matching.iter().map(|(id, _)| *id).collect();
    let visibility = crate::api::handlers::repositories::member_grant_visibility(auth);
    let visible: BTreeSet<Uuid> =
        crate::services::repository_service::RepositoryService::new(state.db.clone())
            .filter_visible_repo_ids(&ids, &visibility)
            .await
            // Fail closed: an authorization error must not widen the set.
            .map_err(|e| {
                connect_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "internal",
                    &format!("could not authorize remote repositories: {e}"),
                )
            })?
            .into_iter()
            .collect();
    Ok(matching
        .into_iter()
        .filter(|(id, _)| visible.contains(id))
        .collect())
}

/// Ask one upstream for the graph of `commit_ids`.
async fn fetch_graph(
    state: &SharedState,
    repo_id: Uuid,
    upstream: &str,
    registry: &str,
    commit_ids: &[String],
) -> Result<ExternalGraph, Response> {
    let request = pb1::GetGraphRequest {
        resource_refs: commit_ids
            .iter()
            .map(|id| pb1::ResourceRef {
                value: Some(pb1::resource_ref::Value::Id(id.clone())),
            })
            .collect(),
    };
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/proto"));
    headers.insert("connect-protocol-version", HeaderValue::from_static("1"));

    let unavailable = |detail: &str| {
        connect_error(
            StatusCode::BAD_GATEWAY,
            "unavailable",
            &format!("could not resolve dependencies on registry '{registry}': {detail}"),
        )
    };

    let reply = super::protobuf_bsr::call_connect_rpc(
        state,
        repo_id,
        upstream,
        GET_GRAPH_RPC,
        &headers,
        Bytes::from(request.encode_to_vec()),
    )
    .await
    .map_err(|e| unavailable(&format!("upstream answered HTTP {}", e.status().as_u16())))?;
    let graph = pb1::GetGraphResponse::decode(reply.body)
        .map_err(|e| unavailable(&format!("upstream reply is not a GetGraphResponse: {e}")))?
        .graph
        .unwrap_or_default();
    ExternalGraph::from_pb(graph, registry).map_err(|e| unavailable(&e))
}

#[cfg(ak_test_shard = "handlers-2")]
#[cfg(test)]
mod tests {
    use super::*;

    fn pb_commit(id: &str, byte: u8) -> pb1::Commit {
        pb1::Commit {
            id: id.to_string(),
            create_time: Some(prost_types::Timestamp {
                seconds: 1_700_000_000,
                nanos: 5,
            }),
            owner_id: format!("owner-{id}"),
            module_id: format!("module-{id}"),
            digest: Some(pb1::Digest {
                r#type: pb1::DigestType::B5 as i32,
                value: vec![byte; 64],
            }),
            created_by_user_id: "u".to_string(),
            source_control_url: String::new(),
        }
    }

    fn edge(from: &str, to: &str) -> pb1::graph::Edge {
        pb1::graph::Edge {
            from_node: Some(pb1::graph::Node {
                commit_id: from.to_string(),
            }),
            to_node: Some(pb1::graph::Node {
                commit_id: to.to_string(),
            }),
        }
    }

    #[test]
    fn registry_of_upstream_is_the_host_and_a_non_default_port() {
        assert_eq!(
            registry_of_upstream("https://buf.build").as_deref(),
            Some("buf.build")
        );
        assert_eq!(
            registry_of_upstream(" https://BUF.build/ ").as_deref(),
            Some("buf.build")
        );
        assert_eq!(
            registry_of_upstream("https://buf.build:443/x").as_deref(),
            Some("buf.build")
        );
        assert_eq!(
            registry_of_upstream("http://10.0.0.5:8080").as_deref(),
            Some("10.0.0.5:8080")
        );
        assert_eq!(registry_of_upstream("not a url"), None);
    }

    #[test]
    fn group_by_registry_skips_ids_without_a_registry() {
        let registries = BTreeMap::from([
            ("a".to_string(), "buf.build".to_string()),
            ("b".to_string(), "BUF.build ".to_string()),
            ("c".to_string(), String::new()),
            ("d".to_string(), "other.example".to_string()),
        ]);
        let ids: Vec<String> = ["a", "b", "c", "d", "e"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let grouped = group_by_registry(&ids, &registries);
        assert_eq!(
            grouped,
            BTreeMap::from([
                (
                    "buf.build".to_string(),
                    vec!["a".to_string(), "b".to_string()]
                ),
                ("other.example".to_string(), vec!["d".to_string()]),
            ])
        );
    }

    #[test]
    fn from_pb_keeps_digests_edges_and_third_registry_tags() {
        let graph = pb1::Graph {
            commits: vec![pb_commit("c1", 0xab), pb_commit("c2", 0x01)],
            edges: vec![edge("c1", "c2")],
            registry_commit_ids: vec![pb1::graph::RegistryCommitId {
                commit_id: "c2".to_string(),
                registry: "third.example".to_string(),
            }],
        };
        let external = ExternalGraph::from_pb(graph, "buf.build").unwrap();

        let c1 = external.commit("c1").unwrap();
        assert_eq!(c1.registry, "buf.build");
        assert_eq!(c1.b5_digest, format!("b5:{}", "ab".repeat(64)));
        assert_eq!(c1.create_time_seconds, 1_700_000_000);
        assert_eq!(external.commit("c2").unwrap().registry, "third.example");
        assert_eq!(
            external.other_registries("buf.build"),
            BTreeSet::from(["third.example".to_string()])
        );
        assert!(external
            .other_registries("third.example")
            .contains("buf.build"));
        assert_eq!(
            external.edges,
            vec![ExternalEdge {
                from_commit_id: "c1".to_string(),
                to_commit_id: "c2".to_string(),
            }]
        );
    }

    #[test]
    fn from_pb_refuses_a_commit_without_a_b5() {
        let mut no_digest = pb_commit("c1", 0);
        no_digest.digest = None;
        let mut short = pb_commit("c2", 0);
        short.digest.as_mut().unwrap().value.truncate(32);
        let mut b4ish = pb_commit("c3", 0);
        b4ish.digest.as_mut().unwrap().r#type = 7;
        for commit in [no_digest, short, b4ish] {
            let graph = pb1::Graph {
                commits: vec![commit],
                ..Default::default()
            };
            assert!(ExternalGraph::from_pb(graph, "buf.build").is_err());
        }
    }

    #[test]
    fn metadata_round_trip_and_commit_to_pb() {
        let graph = ExternalGraph::from_pb(
            pb1::Graph {
                commits: vec![pb_commit("c1", 0x0f)],
                ..Default::default()
            },
            "buf.build",
        )
        .unwrap();
        let metadata = serde_json::json!({ METADATA_KEY: graph.to_metadata() });
        let back = ExternalGraph::from_metadata(Some(&metadata));
        assert_eq!(back, graph);

        let pb = back.commits[0].to_pb().unwrap();
        assert_eq!(pb, pb_commit("c1", 0x0f));

        assert!(ExternalGraph::from_metadata(None).is_empty());
        let garbage = serde_json::json!({ METADATA_KEY: 42 });
        assert!(ExternalGraph::from_metadata(Some(&garbage)).is_empty());
    }

    #[test]
    fn merge_dedups_commits_and_edges() {
        let make = |ids: &[&str], edges: &[(&str, &str)]| ExternalGraph {
            commits: ids
                .iter()
                .map(|id| ExternalCommit {
                    id: id.to_string(),
                    registry: "buf.build".to_string(),
                    owner_id: String::new(),
                    module_id: String::new(),
                    b5_digest: String::new(),
                    create_time_seconds: 0,
                    create_time_nanos: 0,
                    created_by_user_id: String::new(),
                    source_control_url: String::new(),
                })
                .collect(),
            edges: edges
                .iter()
                .map(|(f, t)| ExternalEdge {
                    from_commit_id: f.to_string(),
                    to_commit_id: t.to_string(),
                })
                .collect(),
        };
        let mut graph = make(&["a", "b"], &[("a", "b")]);
        graph.merge(make(&["b", "c"], &[("a", "b"), ("b", "c")]));
        let ids: Vec<&str> = graph.commits.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, vec!["a", "b", "c"]);
        assert_eq!(graph.edges.len(), 2);
    }

    // -- Through the real router, against a mock upstream registry. These
    // need a database and skip without `DATABASE_URL`, like the other DB
    // tests.

    const DEP_ID: &str = "0123456789abcdef0123456789abcdef";
    const FILE_PATH: &str = "acme/api/v1/api.proto";
    const FILE_BODY: &[u8] = b"syntax = \"proto3\";\n// depends on buf.build\n";

    /// A v1beta1 binary push of `acme/api` that names one dependency commit,
    /// `DEP_ID`, held by `registry`.
    async fn push_with_foreign_dep(
        fx: &crate::api::handlers::test_db_helpers::Fixture,
        registry: &str,
    ) -> (StatusCode, Bytes) {
        use super::super::protobuf_wire::proto::v1beta1 as pb1b;
        use crate::api::handlers::test_db_helpers as tdh;

        let request = pb1b::UploadRequest {
            contents: vec![pb1b::upload_request::Content {
                module_ref: Some(pb1b::ModuleRef {
                    value: Some(pb1b::module_ref::Value::Name(pb1b::module_ref::Name {
                        owner: "acme".to_string(),
                        module: "api".to_string(),
                    })),
                }),
                files: vec![pb1b::File {
                    path: FILE_PATH.to_string(),
                    content: FILE_BODY.to_vec(),
                }],
                scoped_label_refs: Vec::new(),
                source_control_url: String::new(),
            }],
            dep_refs: vec![pb1b::upload_request::DepRef {
                commit_id: DEP_ID.to_string(),
                registry: registry.to_string(),
            }],
        };
        tdh::send(
            fx.router_with_auth(super::super::protobuf::router()),
            tdh::post(
                format!(
                    "/{}/buf.registry.module.v1beta1.UploadService/Upload",
                    fx.repo_key
                ),
                "application/proto",
                Bytes::from(request.encode_to_vec()),
            ),
        )
        .await
    }

    /// A public remote protobuf repository whose upstream is a mock registry
    /// answering `GetGraph` with `reply`. Returns the fixture, the mock and
    /// the registry name the CLI would write for it.
    async fn mock_registry(
        reply: pb1::GetGraphResponse,
    ) -> Option<(
        crate::api::handlers::test_db_helpers::Fixture,
        wiremock::MockServer,
        crate::api::handlers::test_db_helpers::SsrfTestAllowlistGuard,
        String,
    )> {
        use crate::api::handlers::test_db_helpers as tdh;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let remote = tdh::Fixture::setup("remote", "protobuf").await?;
        let (upstream, ssrf) = tdh::non_loopback_mock_server().await;
        Mock::given(method("POST"))
            .and(path(format!("/{GET_GRAPH_RPC}")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/proto")
                    .set_body_bytes(reply.encode_to_vec()),
            )
            .mount(&upstream)
            .await;
        sqlx::query("UPDATE repositories SET upstream_url = $1, is_public = true WHERE id = $2")
            .bind(upstream.uri().as_str())
            .bind(remote.repo_id)
            .execute(&remote.pool)
            .await
            .expect("configure the remote repository");
        let registry = registry_of_upstream(&upstream.uri()).expect("a registry name");
        Some((remote, upstream, ssrf, registry))
    }

    /// The case #6010 is about: a module depending on a buf.build commit is
    /// pushed, given the b5 buf computes, and served to a consumer's
    /// `buf dep update` with the foreign commit tagged by its registry.
    #[tokio::test]
    async fn a_foreign_dependency_resolves_through_its_remote_repository_6010() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "protobuf").await else {
            return;
        };
        let reply = pb1::GetGraphResponse {
            graph: Some(pb1::Graph {
                commits: vec![pb_commit(DEP_ID, 0x5a)],
                ..Default::default()
            }),
        };
        let (remote, upstream, _ssrf, registry) = mock_registry(reply).await.expect("remote");
        let _no_proxy = tdh::pin_no_proxy(&upstream);

        let (status, body) = push_with_foreign_dep(&fx, &registry).await;
        assert!(
            status.is_success(),
            "push failed: {status} {}",
            String::from_utf8_lossy(&body)
        );
        let commit = super::super::protobuf_wire::proto::v1beta1::UploadResponse::decode(body)
            .expect("an UploadResponse")
            .commits
            .remove(0);
        let expected = super::super::protobuf_wire::b5_digest(
            &[(FILE_PATH.to_string(), FILE_BODY.to_vec())],
            &[format!("b5:{}", "5a".repeat(64))],
        );
        assert_eq!(
            commit.digest.map(|d| d.value),
            Some(super::super::protobuf_wire::b5_bytes(&expected).unwrap()),
            "the b5 must cover the foreign dependency's b5"
        );

        let request = pb1::GetGraphRequest {
            resource_refs: vec![pb1::ResourceRef {
                value: Some(pb1::resource_ref::Value::Id(commit.id.clone())),
            }],
        };
        let (status, body) = tdh::send(
            fx.router_with_auth(super::super::protobuf::router()),
            tdh::post(
                format!(
                    "/{}/buf.registry.module.v1.GraphService/GetGraph",
                    fx.repo_key
                ),
                "application/proto",
                Bytes::from(request.encode_to_vec()),
            ),
        )
        .await;
        let received = upstream.received_requests().await.unwrap_or_default();
        remote.teardown().await;
        fx.teardown().await;

        assert!(
            status.is_success(),
            "GetGraph failed: {status} {}",
            String::from_utf8_lossy(&body)
        );
        let graph = pb1::GetGraphResponse::decode(body)
            .expect("a GetGraphResponse")
            .graph
            .expect("a graph");
        let ids: Vec<&str> = graph.commits.iter().map(|c| c.id.as_str()).collect();
        assert!(
            ids.contains(&commit.id.as_str()) && ids.contains(&DEP_ID),
            "{ids:?}"
        );
        assert_eq!(
            graph.registry_commit_ids,
            vec![pb1::graph::RegistryCommitId {
                commit_id: DEP_ID.to_string(),
                registry: registry.clone(),
            }]
        );
        assert!(graph.edges.iter().any(|e| {
            e.from_node.as_ref().map(|n| n.commit_id.as_str()) == Some(commit.id.as_str())
                && e.to_node.as_ref().map(|n| n.commit_id.as_str()) == Some(DEP_ID)
        }));
        assert_eq!(
            received.len(),
            1,
            "only the push asks the upstream; GetGraph answers from the record"
        );
    }

    /// No remote repository for the dependency's registry: the push is
    /// refused, and the message says what to configure instead of pointing at
    /// a virtual repository, which cannot help.
    #[tokio::test]
    async fn a_foreign_dependency_without_a_remote_names_what_to_configure_6010() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "protobuf").await else {
            return;
        };
        let (status, body) = push_with_foreign_dep(&fx, "unconfigured.invalid").await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("failed_precondition"), "{text}");
        assert!(text.contains("remote protobuf repository"), "{text}");
        assert!(!text.contains("virtual"), "{text}");
    }

    /// An upstream graph tagging a commit with a registry nothing here is
    /// configured to reach is refused rather than passed on to consumers.
    #[tokio::test]
    async fn an_upstream_naming_an_unconfigured_registry_is_refused_6010() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "protobuf").await else {
            return;
        };
        const THIRD_ID: &str = "fedcba9876543210fedcba9876543210";
        let reply = pb1::GetGraphResponse {
            graph: Some(pb1::Graph {
                commits: vec![pb_commit(DEP_ID, 0x5a), pb_commit(THIRD_ID, 0x6b)],
                edges: vec![edge(DEP_ID, THIRD_ID)],
                registry_commit_ids: vec![pb1::graph::RegistryCommitId {
                    commit_id: THIRD_ID.to_string(),
                    registry: "elsewhere.invalid".to_string(),
                }],
            }),
        };
        let (remote, upstream, _ssrf, registry) = mock_registry(reply).await.expect("remote");
        let _no_proxy = tdh::pin_no_proxy(&upstream);

        let (status, body) = push_with_foreign_dep(&fx, &registry).await;
        remote.teardown().await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::BAD_GATEWAY);
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains("elsewhere.invalid"), "{text}");
    }

    /// An upstream that answers without the commit asked for cannot give the
    /// push its b5; the refusal names the registry.
    #[tokio::test]
    async fn an_upstream_missing_the_commit_is_refused_by_registry_6010() {
        use crate::api::handlers::test_db_helpers as tdh;

        let Some(fx) = tdh::Fixture::setup("local", "protobuf").await else {
            return;
        };
        let reply = pb1::GetGraphResponse {
            graph: Some(pb1::Graph {
                commits: vec![pb_commit("ffffffffffffffffffffffffffffffff", 0x01)],
                ..Default::default()
            }),
        };
        let (remote, upstream, _ssrf, registry) = mock_registry(reply).await.expect("remote");
        let _no_proxy = tdh::pin_no_proxy(&upstream);

        let (status, body) = push_with_foreign_dep(&fx, &registry).await;
        remote.teardown().await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::BAD_GATEWAY);
        let text = String::from_utf8_lossy(&body);
        assert!(text.contains(&registry) && text.contains(DEP_ID), "{text}");
    }
}
