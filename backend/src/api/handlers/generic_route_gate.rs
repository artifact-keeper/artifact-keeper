//! The download controls on the generic byte routes: the age gate, curation, the npm
//! scope policy and the Virtual ownership guard. A repository with none active is
//! untouched.
//!
//! `/api/v1/repositories/{key}/download/*path`, `/general/{key}/*path`,
//! `GET /api/v1/tree/content` and the Virtual branch of
//! `/api/v1/repositories/{key}/artifacts/*path` serve the same stored rows and
//! proxy cache as the format routes, so they make the same decision here, through
//! each format's own gate. There is one implementation of that decision: this module
//! only routes to it, and each format reads the path with the parsing its own route
//! uses.
//!
//! Refusal is the default. A path is decided only when its format recognises it as
//! exactly one coordinate. Anything else answers `403 age_gate_route_required` where
//! the age gate is active and `403 format_route_required` otherwise, including every
//! path of a format with no recogniser, a listing the format route would filter, and
//! a mode the format route cannot enforce. A new shape stays refused until a
//! recogniser reads it the way the route that builds it does. The one exception is an
//! index path through a Virtual with no control on ([`ownership_decision`]).

use axum::response::{IntoResponse, Response};

use crate::api::handlers::proxy_helpers::{self, AgeGateOutcome};
use crate::api::handlers::repositories::{
    generic_route_age_gate_refusal, load_routing_rules, lookup_path_candidates,
    repository_age_gate_applies,
};
use crate::api::SharedState;
use crate::models::repository::{Repository, RepositoryFormat, RepositoryType};
use crate::services::age_gate_service::{resolve_repo_params, AgeGateService};

/// What one gated Remote says about a path.
enum Answer {
    Serve,
    /// A Virtual member's upstream does not host it: out of the walk.
    NotHosted,
    Refuse(Response),
}

/// Whether a path can be read as a path at all. The route has already decoded once,
/// so a `%` is a double encoding, and a `\\` or a dot segment is a path that means
/// something else to whatever reads it next.
fn path_is_plain(path: &str) -> bool {
    !path.contains(['%', '\\'])
        && !crate::services::proxy_service::has_ambiguous_path_chars(path)
        && path
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | ".."))
}

/// Which controls a Remote has active.
struct Controls {
    age: bool,
    curation: bool,
    scope: bool,
}

/// Whether curation could block anything here: the format's own route applies it at
/// download, and a rule or the default action can block. A download consults `pattern`
/// rules, and on PyPI and npm the `popularity` rules that opt in with
/// `download_name_checks`. Read on every request, so a rule added later applies from the
/// next one. A rule set that cannot be read counts.
async fn curation_active(state: &SharedState, repo: &Repository) -> bool {
    if !repo.curation_enabled
        || !matches!(
            repo.format.handler_key(),
            "pypi" | "npm" | "maven" | "cargo" | "vscode" | "nuget" | "oci"
        )
    {
        return false;
    }
    if repo.curation_default_action == "block" {
        return true;
    }
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM curation_rules WHERE enabled = true \
         AND ((rule_type = 'pattern' AND action = 'block') \
              OR ($2 AND rule_type = 'popularity' \
                  AND config -> 'download_name_checks' = 'true'::jsonb)) \
         AND (staging_repo_id = $1 OR staging_repo_id IS NULL))",
    )
    .bind(repo.id)
    .bind(matches!(repo.format.handler_key(), "pypi" | "npm"))
    .fetch_one(&state.db)
    .await
    .unwrap_or(true)
}

fn is_npm(repo: &Repository) -> bool {
    repo.format.handler_key() == "npm"
}

/// The answer for a path that cannot be decided, on a repository with no age gate.
pub(crate) fn format_route_required(repo: &Repository, path: &str) -> Response {
    let handler = repo.format.handler_key();
    tracing::warn!(
        repo = %repo.key, path = %path, handler = %handler,
        "refusing a download on a generic route: a download control is active and the \
         path cannot be matched to one package version"
    );
    proxy_helpers::format_route_required_response(path.rsplit('/').next().unwrap_or(path), handler)
}

async fn curation_decision(
    state: &SharedState,
    repo: &Repository,
    path: &str,
) -> Option<Result<(), Response>> {
    use crate::api::handlers::{maven, npm, pypi};
    match repo.format.handler_key() {
        "pypi" => pypi::generic_route_curation(state, repo, path).await,
        "npm" => npm::generic_route_curation(state, repo, path).await,
        "maven" => maven::generic_route_curation(state, repo, path).await,
        // The OCI route curates manifests only: a blob carries no image identity.
        "oci" if !oci_manifest_path(path) => Some(Ok(())),
        _ => None,
    }
}

/// Whether a path is `{name}/manifests/{reference}`. A repository may itself be named
/// `manifests`, so the position decides.
fn oci_manifest_path(path: &str) -> bool {
    path.rsplit('/')
        .nth(1)
        .is_some_and(|segment| segment.eq_ignore_ascii_case("manifests"))
}

/// The image of a stored manifest path, `v2/{image}/manifests/{reference}`. The image
/// may hold a `manifests` segment of its own, so the last one splits.
fn oci_manifest_image(path: &str) -> Option<&str> {
    if !oci_manifest_path(path) {
        return None;
    }
    let image = path.rsplitn(3, '/').nth(2)?;
    Some(image.strip_prefix("v2/").unwrap_or(image))
}

/// Curation for a hosted row, by the name and version it was stored under, for a path
/// no recogniser reads. An OCI manifest row is named `{image}:{reference}`, while the
/// OCI route judges the image alone and without a version, so its image comes from the
/// stored path.
async fn hosted_row_curation(
    state: &SharedState,
    repo: &Repository,
    stored_path: &str,
    name: &str,
    version: Option<&str>,
) -> Result<(), Response> {
    let (package, version) = match repo.format.handler_key() {
        "pypi" => (
            crate::formats::pypi::PypiHandler::normalize_name(name),
            version,
        ),
        "nuget" => (name.to_lowercase(), version),
        "oci" => match oci_manifest_image(stored_path) {
            Some(image) => (image.to_string(), None),
            None => (name.to_string(), version),
        },
        _ => (name.to_string(), version),
    };
    let info = proxy_helpers::repo_info_from_member(repo);
    proxy_helpers::enforce_curation(&state.db, &info, &package, version).await
}

async fn decide(state: &SharedState, repo: &Repository, path: &str, as_member: bool) -> Answer {
    use crate::api::handlers::npm;
    if repo.repo_type != RepositoryType::Remote {
        return Answer::Serve;
    }
    let controls = Controls {
        age: repository_age_gate_applies(repo),
        curation: curation_active(state, repo).await,
        scope: is_npm(repo) && npm::scope_policy_active(&state.db, repo.id).await,
    };
    if !(controls.age || controls.curation || controls.scope) {
        return Answer::Serve;
    }
    let refuse = || {
        Answer::Refuse(if controls.age {
            generic_route_age_gate_refusal(repo, path)
        } else {
            format_route_required(repo, path)
        })
    };
    if !path_is_plain(path) {
        return refuse();
    }
    // The decision is about the requested path. A rule would fetch another one.
    let rules = load_routing_rules(&state.db, repo.id).await;
    if crate::services::routing_rules::apply_routing_rules(path, &rules).is_some() {
        return refuse();
    }
    // A Virtual's own rules were applied to it already. A member's rules hold for what
    // that member serves, so a member that blocks the package leaves the walk. On npm
    // its age gate answers first, as on the tarball route: a version it finds too young
    // ends the walk, and a rule on the member must not lift that. PyPI's own route
    // leaves the member out before its age gate.
    let mut blocked_member = false;
    if controls.curation {
        match curation_decision(state, repo, path).await {
            None => return refuse(),
            Some(Err(_)) if as_member && controls.age && is_npm(repo) => blocked_member = true,
            Some(Err(_)) if as_member => return Answer::NotHosted,
            Some(Err(response)) => return Answer::Refuse(response),
            Some(Ok(())) => {}
        }
    }
    if controls.scope {
        match npm::generic_route_scope(state, repo, path).await {
            None => return refuse(),
            Some(false) if as_member => return Answer::NotHosted,
            Some(false) => {
                return Answer::Refuse(
                    crate::error::AppError::NotFound("Tarball not found".to_string())
                        .into_response(),
                )
            }
            Some(true) => {}
        }
    }
    if !controls.age {
        return Answer::Serve;
    }
    let params = match resolve_repo_params(&state.db, repo.id).await {
        Ok(params) => params,
        Err(e) => return Answer::Refuse(e.into_response()),
    };
    // Go in `upstream_publish_time`: its route fails closed on this too.
    if !AgeGateService::is_applicable(&params) {
        return refuse();
    }
    use crate::api::handlers::{goproxy, maven, pypi};
    let outcome = match AgeGateService::normalize_format(repo.format.clone()) {
        RepositoryFormat::Pypi => pypi::generic_route_age_gate(state, repo, path, as_member).await,
        RepositoryFormat::Npm => npm::generic_route_age_gate(state, repo, path, as_member).await,
        RepositoryFormat::Maven => {
            maven::generic_route_age_gate(state, repo, path, as_member).await
        }
        RepositoryFormat::Go => goproxy::generic_route_age_gate(state, repo, path).await,
        _ => None,
    };
    match outcome {
        Some(Ok(AgeGateOutcome::Allowed)) if blocked_member => Answer::NotHosted,
        Some(Ok(AgeGateOutcome::Allowed)) => Answer::Serve,
        Some(Ok(AgeGateOutcome::NotHosted)) => Answer::NotHosted,
        Some(Err(response)) => Answer::Refuse(response),
        // No format route here can serve a substitute under the requested path, and
        // none of them answers with one.
        Some(Ok(AgeGateOutcome::Substitute(()))) | None => refuse(),
    }
}

/// The decision for a direct Remote, ahead of every read: `Some` is the answer. Its own
/// rejected or held copy of the file counts here as it does through a Virtual.
pub(crate) async fn direct_remote(
    state: &SharedState,
    repo: &Repository,
    path: &str,
) -> Option<Response> {
    if repo.repo_type != RepositoryType::Remote {
        return None;
    }
    match first_stored_refusal(state, std::slice::from_ref(repo), path).await {
        Ok(Some((_, refusal))) | Err(refusal) => return Some(refusal),
        Ok(None) => {}
    }
    match decide(state, repo, path, false).await {
        Answer::Serve | Answer::NotHosted => None,
        Answer::Refuse(response) => Some(response),
    }
}

/// A Remote's own stored copy of a file, with its hold.
#[derive(sqlx::FromRow)]
struct StoredCopy {
    id: uuid::Uuid,
    repository_id: uuid::Uuid,
    storage_key: String,
    quarantine_status: Option<String>,
    quarantine_until: Option<chrono::DateTime<chrono::Utc>>,
}

/// The first Remote in `members` whose own stored copy of the file at `path` is
/// rejected or held: its position, and that refusal. The walk asks a Remote's upstream
/// and never reads these rows, but the decision is about the file. Proxy-cache rows are
/// left to the cache's own hold.
///
/// An npm or PyPI path that still holds a `%` after the route's decoding is refused at
/// the first Remote: the rows are looked up by the decoded name, and an upstream may
/// decode once more.
async fn first_stored_refusal(
    state: &SharedState,
    members: &[Repository],
    path: &str,
) -> Result<Option<(usize, Response)>, Response> {
    let remotes: Vec<uuid::Uuid> = members
        .iter()
        .filter(|m| m.repo_type == RepositoryType::Remote)
        .map(|m| m.id)
        .collect();
    let Some((rank, first)) = members
        .iter()
        .enumerate()
        .find(|(_, m)| m.repo_type == RepositoryType::Remote)
    else {
        return Ok(None);
    };
    if path.contains('%') && matches!(first.format.handler_key(), "npm" | "pypi") {
        let refusal = if repository_age_gate_applies(first) {
            generic_route_age_gate_refusal(first, path)
        } else {
            format_route_required(first, path)
        };
        return Ok(Some((rank, refusal)));
    }
    let copies: Vec<StoredCopy> = if first.format.handler_key() == "pypi" {
        // The package route finds a stored file by its name, whatever its directory.
        let file = path.rsplit('/').next().unwrap_or(path);
        let file = file.strip_suffix(".metadata").unwrap_or(file);
        if file.is_empty() {
            return Ok(None);
        }
        sqlx::query_as::<_, StoredCopy>(
            "SELECT id, repository_id, storage_key, quarantine_status, quarantine_until \
             FROM artifacts WHERE repository_id = ANY($1) AND is_deleted = false \
             AND quarantine_status IS NOT NULL \
             AND (reverse(path) LIKE $2 || '%' ESCAPE '\\' OR path = $3)",
        )
        .bind(&remotes)
        .bind(proxy_helpers::reverse_suffix_for_like(file))
        .bind(file)
        .fetch_all(&state.db)
        .await
    } else {
        sqlx::query_as::<_, StoredCopy>(
            "SELECT id, repository_id, storage_key, quarantine_status, quarantine_until \
             FROM artifacts WHERE repository_id = ANY($1) AND is_deleted = false \
             AND quarantine_status IS NOT NULL AND path = ANY($2)",
        )
        .bind(&remotes)
        .bind(lookup_path_candidates(path, &first.format))
        .fetch_all(&state.db)
        .await
    }
    .map_err(|e| crate::error::AppError::Database(e.to_string()).into_response())?;

    let mut refusal: Option<(usize, Response)> = None;
    for copy in copies {
        if crate::services::proxy_service::ProxyService::is_proxy_cache_key(&copy.storage_key) {
            continue;
        }
        let Some(rank) = members.iter().position(|m| m.id == copy.repository_id) else {
            continue;
        };
        if refusal.as_ref().is_some_and(|(found, _)| *found <= rank) {
            continue;
        }
        let row = crate::services::quarantine_service::GateRow {
            artifact_id: copy.id,
            repository_id: copy.repository_id,
            quarantine_status: copy.quarantine_status.as_deref(),
            quarantine_until: copy.quarantine_until,
        };
        if let Err(e) =
            crate::services::quarantine_service::enforce_hold_gate(&state.db, &row).await
        {
            refusal = Some((rank, e.into_response()));
        }
    }
    Ok(refusal)
}

/// The members a Virtual's walk may use for `path`.
///
/// When a hosted member the caller may read owns the exact path, the file is served
/// from it: gated Remotes leave the walk, stored rows included, and nothing asks their
/// upstreams. An owner the caller may not read does not change this answer, so a young
/// file still gets its 451 rather than a 404 that reveals the owner. Otherwise every
/// gated member is asked, as the npm route does. One that hosts the version and
/// withholds it, or that cannot be read, or that cannot decide the path, ends the
/// request with its answer, and one that does not host it leaves the walk.
///
/// A Remote that rejected or holds its own stored copy ends the request too, whatever
/// its upstream has, unless a hosted member ranked above it owns the path.
pub(crate) async fn virtual_walk_members(
    state: &SharedState,
    virtual_repo: &Repository,
    path: &str,
    members: Vec<Repository>,
    owned_path: Option<&str>,
) -> Result<Vec<Repository>, Response> {
    let readable_rows = match owned_path {
        Some(owned) => proxy_helpers::hosted_member_rows(&state.db, &members, owned).await?,
        None => Vec::new(),
    };
    // The Virtual's own rules come first, as on the format route. A hosted file at a
    // path no recogniser reads is judged by its row.
    if curation_active(state, virtual_repo).await {
        let decision = if path_is_plain(path) {
            curation_decision(state, virtual_repo, path).await
        } else {
            None
        };
        match decision {
            Some(result) => result?,
            None if readable_rows.is_empty() => {
                return Err(format_route_required(virtual_repo, path))
            }
            None => {
                let stored_path = owned_path.unwrap_or(path);
                for (name, version) in &readable_rows {
                    hosted_row_curation(state, virtual_repo, stored_path, name, version.as_deref())
                        .await?;
                }
            }
        }
    }
    if let Some((rank, refusal)) = first_stored_refusal(state, &members, path).await? {
        let owned_above = match owned_path {
            Some(owned) => {
                let above = &members[..rank];
                !proxy_helpers::hosted_member_rows(&state.db, above, owned)
                    .await?
                    .is_empty()
            }
            None => false,
        };
        if !owned_above {
            return Err(refusal);
        }
    }
    if !readable_rows.is_empty() {
        return Ok(members
            .into_iter()
            .filter(|member| !repository_age_gate_applies(member))
            .collect());
    }
    let guarded = matches!(virtual_repo.format.handler_key(), "pypi" | "npm");
    let members = if guarded && owner_guard_applies(state, virtual_repo, &members).await? {
        ownership_decision(state, virtual_repo, members, path).await?
    } else {
        members
    };
    let mut walk = Vec::with_capacity(members.len());
    for member in members {
        match decide(state, &member, path, true).await {
            Answer::Serve => walk.push(member),
            Answer::NotHosted => {}
            Answer::Refuse(response) => return Err(response),
        }
    }
    Ok(walk)
}

/// Whether a Virtual has a Remote this caller could reach and any hosted member at all.
/// The hosted side is read over every member, as the format routes do: narrowing it to
/// what the caller may read would drop the isolation a private owner asserts.
async fn owner_guard_applies(
    state: &SharedState,
    virtual_repo: &Repository,
    members: &[Repository],
) -> Result<bool, Response> {
    if !members
        .iter()
        .any(|m| m.repo_type == RepositoryType::Remote)
    {
        return Ok(false);
    }
    // UNFILTERED-ENFORCEMENT: only answers whether any hosted member exists; a
    // hidden owner must still isolate its names, and no member is returned.
    Ok(
        proxy_helpers::fetch_virtual_members(&state.db, virtual_repo.id)
            .await?
            .iter()
            .any(|m| m.repo_type != RepositoryType::Remote),
    )
}

/// Run the format route's ownership guard over the members. An index path states the
/// name it is about, so it is refused only when a hosted member owns that name. Any
/// other path the guard cannot read is refused: it could be a claim on a hosted name.
async fn ownership_decision(
    state: &SharedState,
    virtual_repo: &Repository,
    members: Vec<Repository>,
    path: &str,
) -> Result<Vec<Repository>, Response> {
    use crate::api::handlers::{npm, pypi};
    let is_pypi = virtual_repo.format.handler_key() == "pypi";
    let index_owned = if is_pypi {
        pypi::generic_route_index_owned(state, virtual_repo.id, path).await
    } else {
        npm::generic_route_index_owned(state, virtual_repo.id, path).await
    };
    match index_owned {
        Some(Ok(false)) => return Ok(members),
        Some(Err(response)) => return Err(response),
        Some(Ok(true)) => return Err(format_route_required(virtual_repo, path)),
        None if !path_is_plain(path) => return Err(format_route_required(virtual_repo, path)),
        None => {}
    }
    let decided = if is_pypi {
        pypi::generic_route_ownership(state, virtual_repo, members, path).await
    } else {
        npm::generic_route_ownership(state, virtual_repo, members, path).await
    };
    decided.unwrap_or_else(|| Err(format_route_required(virtual_repo, path)))
}
