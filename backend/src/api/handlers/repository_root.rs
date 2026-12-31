//! The bare URL of a repository, `GET /<format>/<repo_key>/` (#7621).
//!
//! No package client reads it, but a tool that checks a connection requests
//! exactly the configured URL: Artifactory's Test button on a remote
//! repository, a monitoring probe, a browser. One handler answers it for every
//! format, so a format router must not register `/:repo_key` for reads itself.
//!
//! Who may read the repository was already decided by
//! `repo_visibility_middleware`, which every format route sits behind: an
//! unknown or unreadable repository never reaches this handler. An upstream is
//! never contacted, so the answer is about this server and not about the
//! registry a Remote points at.

use axum::extract::State;
use axum::http::Uri;
use axum::response::Response;
use axum::routing::get;
use axum::Router;

use crate::api::handlers::proxy_helpers::resolve_repo_by_key;
use crate::api::middleware::auth::extract_repo_key;
use crate::api::SharedState;
use crate::models::repository::RepositoryFormat;

/// What stands before the repository key in a URL, and the
/// [`RepositoryFormat::handler_key`]s served there. `/general` serves the files
/// of a repository of any format, which the empty list stands for.
///
/// `/v2` is absent because container clients check `/v2/` itself, and `/ext`
/// because a plugin answers its own root.
const MOUNTS: &[(&str, &[&str])] = &[
    ("/general", &[]),
    ("/npm", &["npm"]),
    ("/maven", &["maven"]),
    ("/pypi", &["pypi"]),
    ("/debian", &["debian"]),
    ("/nuget", &["nuget"]),
    ("/rpm", &["rpm"]),
    ("/cargo", &["cargo"]),
    ("/api/cargo", &["cargo"]),
    ("/gems", &["rubygems"]),
    ("/lfs", &["gitlfs"]),
    ("/pub", &["pub"]),
    ("/go", &["go"]),
    ("/helm", &["helm"]),
    ("/api/helm", &["helm"]),
    ("/composer", &["composer"]),
    ("/conan", &["conan"]),
    ("/alpine", &["alpine"]),
    ("/pacman", &["pacman"]),
    ("/conda", CONDA),
    ("/conda/t/:token", CONDA),
    ("/t/:token/conda", CONDA),
    ("/swift", &["swift"]),
    ("/terraform", &["terraform"]),
    ("/cocoapods", &["cocoapods"]),
    ("/hex", &["hex"]),
    ("/huggingface", &["huggingface"]),
    ("/mcp", &["mcp"]),
    ("/jetbrains", &["jetbrains"]),
    ("/agentplugins", &["agentplugins"]),
    ("/chef", &["chef"]),
    ("/puppet", &["puppet"]),
    ("/ansible", &["ansible"]),
    ("/cran", &["cran"]),
    ("/bazel", &["bazel"]),
    ("/ivy", &["sbt"]),
    ("/vscode", &["vscode"]),
    ("/proto", &["protobuf"]),
    ("/incus", &["incus"]),
    ("/lxc", &["incus"]),
];

const CONDA: &[&str] = &["conda", "conda_native"];

/// The root of every mount, to be merged into the format routes.
pub fn router() -> Router<SharedState> {
    MOUNTS
        .iter()
        .fold(Router::new(), |router, (mount, handlers)| {
            let root = get(move |state, uri| repository_root(state, uri, handlers));
            // axum treats the two spellings as different routes.
            router
                .route(&format!("{mount}/:repo_key"), root.clone())
                .route(&format!("{mount}/:repo_key/"), root)
        })
}

async fn repository_root(
    State(state): State<SharedState>,
    uri: Uri,
    handlers: &'static [&'static str],
) -> Result<&'static str, Response> {
    let formats: Vec<&str> = RepositoryFormat::ALL
        .iter()
        .filter(|format| handlers.is_empty() || handlers.contains(&format.handler_key()))
        .map(RepositoryFormat::as_key)
        .collect();
    let label = format!("a '{}'", handlers.first().unwrap_or(&"generic"));
    // The key the visibility middleware judged, wherever the URL carries it.
    resolve_repo_by_key(&state.db, &extract_repo_key(uri.path()), &formats, &label).await?;
    Ok("This is a package repository. Use its URL in a package client.\n")
}

#[cfg(ak_test_shard = "handlers-1")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::{Method, StatusCode};

    /// Formats without a client protocol of their own; `/general` serves them.
    const GENERAL_ONLY: &[&str] = &["generic", "mlmodel", "vagrant", "opkg", "p2"];

    /// The mounts whose own format this is.
    fn mounts_of(format: &RepositoryFormat) -> Vec<&'static str> {
        MOUNTS
            .iter()
            .filter(|(_, handlers)| handlers.contains(&format.handler_key()))
            .map(|(mount, _)| *mount)
            .collect()
    }

    /// A new format must be given a root, or be named here as one without.
    #[test]
    fn every_format_has_a_root_7621() {
        for format in RepositoryFormat::ALL {
            let key = format.handler_key();
            let without = key == "oci" || GENERAL_ONLY.contains(&key);
            assert_eq!(mounts_of(format).is_empty(), without, "{}", format.as_key());
        }
    }

    async fn status(app: &Router, method: &Method, uri: &str, bearer: Option<&str>) -> StatusCode {
        let mut request = axum::http::Request::builder()
            .method(method.clone())
            .uri(uri);
        if let Some(token) = bearer {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let request = request.body(axum::body::Body::empty()).unwrap();
        tdh::send(app.clone(), request).await.0
    }

    /// Through the full router, for every format, repository type, mount and
    /// spelling: 200 for a caller who may read the repository, 401 without a
    /// credential, 404 for an unknown key. The Remotes' upstream is
    /// unreachable, so a 200 also shows that it is not asked.
    #[tokio::test]
    async fn the_bare_repository_url_answers_for_every_format_7621() {
        for repo_type in ["local", "remote", "virtual"] {
            let Some(fx) = tdh::Fixture::setup(repo_type, "generic").await else {
                return;
            };
            let auth = crate::services::auth_service::AuthService::new(
                fx.pool.clone(),
                std::sync::Arc::new(fx.state.config.clone()),
            );
            let scopes = vec!["read:artifacts".to_string()];
            let (token, _) = auth
                .generate_api_token(fx.user_id, "repository-root", scopes, None)
                .await
                .expect("mint API token");
            let app = crate::api::routes::create_router(fx.state.clone());
            let key = &fx.repo_key;
            for format in RepositoryFormat::ALL {
                sqlx::query(
                    "UPDATE repositories SET format = $2::text::repository_format, \
                     upstream_url = $3 WHERE id = $1",
                )
                .bind(fx.repo_id)
                .bind(format.as_key())
                .bind((repo_type == "remote").then_some("http://127.0.0.1:9/upstream"))
                .execute(&fx.pool)
                .await
                .expect("set format");
                for mount in mounts_of(format).into_iter().chain(["/general"]) {
                    let in_url = mount.contains(":token");
                    let mount = mount.replace(":token", &token);
                    let bearer = (!in_url).then_some(token.as_str());
                    for slash in ["", "/"] {
                        for method in [Method::GET, Method::HEAD] {
                            let uri = format!("{mount}/{key}{slash}");
                            let got = status(&app, &method, &uri, bearer).await;
                            let what = format!("{repo_type} {} {method} {uri}", format.as_key());
                            assert_eq!(got, StatusCode::OK, "{what}");
                        }
                    }
                    if !in_url {
                        let uri = format!("{mount}/{key}/");
                        let got = status(&app, &Method::GET, &uri, None).await;
                        assert_eq!(got, StatusCode::UNAUTHORIZED, "{repo_type} {uri}");
                    }
                    let uri = format!("{mount}/no-{key}/");
                    let got = status(&app, &Method::GET, &uri, bearer).await;
                    assert_eq!(got, StatusCode::NOT_FOUND, "{repo_type} {uri}");
                }
            }
            // The last format is not npm: a URL of another format is refused.
            let uri = format!("/npm/{key}/");
            let got = status(&app, &Method::GET, &uri, Some(&token)).await;
            assert_eq!(got, StatusCode::BAD_REQUEST, "{repo_type}");
            // PyPI uploads share the root URL; a read must not hide them.
            let uri = format!("/pypi/{key}/");
            let got = status(&app, &Method::POST, &uri, None).await;
            assert_eq!(got, StatusCode::UNAUTHORIZED, "{repo_type}");
            let got = status(&app, &Method::PUT, &format!("/npm/{key}/"), None).await;
            assert_eq!(got, StatusCode::UNAUTHORIZED, "{repo_type}");
            fx.teardown().await;
        }
    }
}
