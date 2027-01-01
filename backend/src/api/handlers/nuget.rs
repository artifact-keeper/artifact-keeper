//! NuGet v3 Server API handlers.
//!
//! Implements the endpoints required for `dotnet nuget push` and
//! `dotnet add package` against a NuGet v3 feed.
//!
//! Routes are mounted at `/nuget/{repo_key}/...`:
//!   GET  /nuget/{repo_key}/v3/index.json                                      — Service index
//!   GET  /nuget/{repo_key}/v3/search                                          — Search packages
//!   GET  /nuget/{repo_key}/v3/autocomplete                                    — Id/version autocomplete
//!   GET  /nuget/{repo_key}/v3/registration/{id}/index.json                    — Package registration
//!   GET  /nuget/{repo_key}/v3/registration/{id}/{page...}.json                — Registration page (remote)
//!   GET  /nuget/{repo_key}/v3/flatcontainer/{id}/index.json                   — Version list
//!   GET  /nuget/{repo_key}/v3/flatcontainer/{id}/{version}/{id}.{version}.nupkg — Download
//!   PUT  /nuget/{repo_key}/api/v2/package                                     — Push package

use axum::body::Body;
use axum::extract::{Path, Query, RawQuery, State};
use axum::http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, put};
use axum::Extension;
use axum::Router;
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tracing::{info, warn};

use crate::api::extractors::RequestBaseUrl;
use crate::api::handlers::proxy_helpers::{self, RepoInfo};
use crate::api::middleware::auth::AuthExtension;
use crate::api::SharedState;
use crate::models::repository::{RepositoryFormat, RepositoryType};
use crate::services::curation_service::version_compare;
use crate::services::quarantine_service::HeldRows;
use crate::storage::StorageLocation;

// ---------------------------------------------------------------------------
// Router
// ---------------------------------------------------------------------------

pub fn router() -> Router<SharedState> {
    Router::new()
        // Service index (NuGet discovery document)
        .route("/:repo_key/v3/index.json", get(service_index))
        // Search
        .route("/:repo_key/v3/search", get(search_packages))
        // Package ID and version autocomplete
        .route("/:repo_key/v3/autocomplete", get(autocomplete_packages))
        // Package registration
        .route(
            "/:repo_key/v3/registration/:id/index.json",
            get(registration_index),
        )
        // Registration pages linked from paginated upstream registration indexes.
        .route(
            "/:repo_key/v3/registration/:id/*subpath",
            get(registration_subresource),
        )
        // Flat container — version list
        .route(
            "/:repo_key/v3/flatcontainer/:id/index.json",
            get(flatcontainer_versions),
        )
        // Flat container — download .nupkg
        .route(
            "/:repo_key/v3/flatcontainer/:id/:version/:filename",
            get(flatcontainer_download),
        )
        // Push package (dotnet nuget push).
        // Register both with and without trailing slash because `dotnet nuget
        // push` appends a trailing slash to the PackagePublish/2.0.0 URL
        // discovered from the v3 service index.
        .route("/:repo_key/api/v2/package", put(push_package))
        .route("/:repo_key/api/v2/package/", put(push_package))
        // NuGet/Chocolatey V2 (OData) read protocol (#2775). Chocolatey and the
        // classic `nuget` V2 client speak OData, not V3. A single catch-all
        // dispatches the service document, `$metadata`, the `FindPackagesById()`
        // / `Packages(...)` / `Search()` OData queries and the `package/{id}/
        // {version}` content route. Remote repos proxy (and URL-rewrite) their
        // upstream V2 feed; hosted repos answer from local rows.
        .route("/:repo_key/v2", get(v2_service_document))
        .route("/:repo_key/v2/", get(v2_service_document))
        .route("/:repo_key/v2/*odata", get(v2_odata))
}

// ---------------------------------------------------------------------------
// Repository resolution
// ---------------------------------------------------------------------------

async fn resolve_nuget_repo(db: &PgPool, repo_key: &str) -> Result<RepoInfo, Response> {
    proxy_helpers::resolve_repo_by_key(
        db,
        repo_key,
        &["nuget", "chocolatey", "powershell"],
        "a NuGet",
    )
    .await
}

/// Resolve the set of repository IDs whose local `artifacts` rows should back
/// a read query for `repo`.
///
/// * For a hosted / local repo this is simply `[repo.id]`.
/// * For a virtual repo it is the IDs of all **non-remote** member repos
///   (Local / Staging), so local listing/search endpoints federate across
///   members. Remote members are handled separately via the proxy fallback
///   because their content is fetched on demand rather than stored locally.
///
/// Returns the resolved IDs alongside the list of virtual members (empty for
/// non-virtual repos) so callers can additionally proxy remote members.
async fn effective_local_repo_ids(
    db: &PgPool,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
) -> Result<(Vec<uuid::Uuid>, Vec<crate::models::repository::Repository>), Response> {
    if repo.repo_type != RepositoryType::Virtual {
        return Ok((vec![repo.id], Vec::new()));
    }

    // Caller-authorized member walk (#3323). Every consumer of this function
    // renders CONTENT from the ids it returns — the V3 search results, the
    // registration and flat-container version indexes, the V2 OData feed — and
    // it also returns the member list the remote half of those handlers proxies
    // through, so both halves must be the set this caller may read directly.
    let members = proxy_helpers::authorized_virtual_members(db, auth, repo.id).await?;
    let local_ids: Vec<uuid::Uuid> = members
        .iter()
        .filter(|m| m.repo_type != RepositoryType::Remote)
        .map(|m| m.id)
        .collect();
    Ok((local_ids, members))
}

/// What the indexes of `repo` do with the rows on hold.
fn held_rows(repo: &RepoInfo) -> HeldRows {
    HeldRows::in_index_of(repo.repo_type == RepositoryType::Virtual)
}

/// Caller-authorized form of [`effective_local_repo_ids`] for BYTE-serving
/// paths (#3324). The route middleware authorizes only the URL repository —
/// for a public Virtual parent an anonymous caller passes — so a member must
/// additionally be one this caller may read directly, the same
/// `authorize_virtual_members` filter the V3 virtual download applies through
/// `resolve_virtual_download`. The fallible form is used so a failed
/// visibility query surfaces as a retryable server error instead of being
/// flattened into an empty id set, which the download would answer with a
/// definitive "Package version not found" (#3321).
///
/// Each id is paired with that repository's own [`StorageLocation`] (#3329):
/// a virtual member's `storage_key` is rooted at the MEMBER's backend + path,
/// not the parent's, so byte serving must open storage from the location of
/// whichever repository the winning artifact row belongs to — exactly as the
/// V3 flat-container path does through `local_lookup_artifact`.
async fn effective_local_repo_locations_for_caller(
    db: &PgPool,
    repo: &RepoInfo,
    auth: Option<&AuthExtension>,
) -> Result<Vec<(uuid::Uuid, StorageLocation)>, Response> {
    if repo.repo_type != RepositoryType::Virtual {
        return Ok(vec![(repo.id, repo.storage_location())]);
    }
    let members = proxy_helpers::fetch_virtual_members(db, repo.id).await?;
    let members =
        proxy_helpers::try_authorize_virtual_members_or_challenge(db, auth, repo.id, members)
            .await?;
    Ok(members
        .iter()
        .filter(|m| m.repo_type != RepositoryType::Remote)
        .map(|m| (m.id, m.storage_location()))
        .collect())
}

/// Detect a NuGet pre-release version. Per the SemVer rules NuGet follows, a
/// pre-release version carries a `-` separated suffix after the version core
/// (e.g. `2.0.0-beta.1`). Stable versions have no such suffix.
fn is_prerelease_version(version: &str) -> bool {
    version.contains('-')
}

/// Pick the version to surface as "latest" for a package in search results.
///
/// When `include_prerelease` is false, the highest **stable** version wins and
/// pre-release versions are only considered when no stable version exists.
/// When true, the highest version overall (stable or pre-release) wins.
/// Returns `"0.0.0"` when `versions` is empty.
fn select_latest_version(versions: &[String], include_prerelease: bool) -> &str {
    let highest = |candidates: &[&String]| -> Option<String> {
        candidates
            .iter()
            .max_by(|a, b| version_compare(a, b).cmp(&0))
            .map(|s| s.to_string())
    };

    if !include_prerelease {
        let stable: Vec<&String> = versions
            .iter()
            .filter(|v| !is_prerelease_version(v))
            .collect();
        if let Some(best) = highest(&stable) {
            // Return a borrow of the original slice element matching `best`.
            return versions
                .iter()
                .find(|v| **v == best)
                .map(String::as_str)
                .unwrap_or("0.0.0");
        }
    }

    let all: Vec<&String> = versions.iter().collect();
    match highest(&all) {
        Some(best) => versions
            .iter()
            .find(|v| **v == best)
            .map(String::as_str)
            .unwrap_or("0.0.0"),
        None => "0.0.0",
    }
}

// ---------------------------------------------------------------------------
// Remote (proxy) upstream discovery + URL rewriting (#2775)
// ---------------------------------------------------------------------------
//
// NuGet V3 has no fixed on-disk layout: the `RegistrationsBaseUrl` and
// `PackageBaseAddress` resources live at whatever host/path the upstream feed
// advertises in its service index (nuget.org serves flat-container from
// `/v3-flatcontainer/` and registrations from `/v3/registration5-gz-semver2/`).
// A proxy therefore MUST read the upstream service index first and resolve those
// bases before it can fetch registrations or package content — appending a
// hard-coded `v3/flatcontainer/...` path to the configured upstream URL (the old
// behaviour) does not resolve against a real feed. Once fetched, every upstream
// URL embedded in a registration document is rewritten back to this proxy so the
// client's follow-up downloads come through us and get cached.

/// Base URLs resolved from an upstream NuGet V3 service index.
#[derive(Debug, Clone, Default)]
struct NugetUpstreamResources {
    registration_base: Option<String>,
    /// Every registration base the index advertises, at most
    /// [`MAX_REGISTRATION_BASES`]. Registrations are fetched from
    /// `registration_base` only, but a search result may link to any of them.
    registration_aliases: Vec<String>,
    package_base: Option<String>,
    search_base: Option<String>,
    autocomplete_base: Option<String>,
}

/// Which protocol an upstream feed speaks (#4122).
///
/// A V2 feed (Chocolatey, `nuget.exe`'s `/api/v2`) has no service index at all,
/// so the V3 surface used to 502 on discovery and — inside a virtual
/// repository — skip the member silently. The two are translated rather than
/// kept apart: a client's protocol is its own choice and says nothing about how
/// a member stores its packages.
#[derive(Debug, Clone)]
enum UpstreamProtocol {
    V3(NugetUpstreamResources),
    /// Legacy OData feed root, e.g. `https://chocolatey.org/api/v2`.
    V2 {
        base: String,
    },
}

/// Decide the protocol from a fetched service-index body.
///
/// Pure, and deliberately conservative: only a body that is not JSON, or that
/// advertises neither V3 base, is read as V2. A 5xx or a timeout never reaches
/// here — see [`discover_upstream_protocol`] — because treating a transient
/// outage as "this feed is V2" would 404 every package on a working V3 feed.
fn upstream_protocol_from_index(body: &[u8], upstream_url: &str) -> UpstreamProtocol {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(index) => {
            let resources = parse_upstream_resources(&index);
            if resources.registration_base.is_some() || resources.package_base.is_some() {
                UpstreamProtocol::V3(resources)
            } else {
                UpstreamProtocol::V2 {
                    base: v2_feed_base(upstream_url),
                }
            }
        }
        Err(_) => UpstreamProtocol::V2 {
            base: v2_feed_base(upstream_url),
        },
    }
}

/// The OData feed root for a V2 upstream: the configured URL, minus the
/// `index.json` a caller may have appended out of habit.
fn v2_feed_base(upstream_url: &str) -> String {
    let trimmed = upstream_url.trim_end_matches('/');
    trimmed
        .strip_suffix("/index.json")
        .unwrap_or(trimmed)
        .to_string()
}

/// Normalise a configured upstream URL to its `index.json` service document.
/// Accepts either the full `.../index.json` URL (what a `nuget` source is
/// usually set to) or a bare base, appending `index.json` in the latter case.
fn nuget_service_index_url(upstream_url: &str) -> String {
    let trimmed = upstream_url.trim_end_matches('/');
    if trimmed.ends_with("index.json") {
        trimmed.to_string()
    } else {
        format!("{}/index.json", trimmed)
    }
}

/// Registration bases kept from one service index (nuget.org advertises three);
/// bounds the work an upstream can cause per rewritten document.
const MAX_REGISTRATION_BASES: usize = 8;

/// The distinct registration bases of a service index, in index order.
fn registration_bases(resources: &[serde_json::Value]) -> Vec<String> {
    let mut bases: Vec<String> = Vec::new();
    for resource in resources {
        let is_registration = resource["@type"]
            .as_str()
            .is_some_and(|kind| kind.starts_with("RegistrationsBaseUrl"));
        let Some(base) = resource["@id"].as_str().filter(|_| is_registration) else {
            continue;
        };
        let base = base.trim_end_matches('/');
        if !base.is_empty() && !bases.iter().any(|known| known == base) {
            bases.push(base.to_string());
        }
        if bases.len() == MAX_REGISTRATION_BASES {
            break;
        }
    }
    bases
}

/// Pick the `@id` of the first resource whose `@type` equals `exact`, falling
/// back to the first whose `@type` starts with `prefix` (NuGet advertises the
/// same base under versioned `@type`s, e.g. `RegistrationsBaseUrl/3.6.0`).
fn pick_resource<'a>(
    resources: &'a [serde_json::Value],
    exact: &str,
    prefix: &str,
) -> Option<&'a str> {
    resources
        .iter()
        .find(|r| r.get("@type").and_then(|t| t.as_str()) == Some(exact))
        .or_else(|| {
            resources.iter().find(|r| {
                r.get("@type")
                    .and_then(|t| t.as_str())
                    .map(|t| t.starts_with(prefix))
                    .unwrap_or(false)
            })
        })
        .and_then(|r| r.get("@id").and_then(|v| v.as_str()))
}

/// Parse an upstream service-index document into the resource base URLs the
/// proxy needs. Pure (no IO) so it is unit-testable without a live upstream.
fn parse_upstream_resources(index: &serde_json::Value) -> NugetUpstreamResources {
    let empty = Vec::new();
    let resources = index
        .get("resources")
        .and_then(|r| r.as_array())
        .unwrap_or(&empty);
    NugetUpstreamResources {
        // NuGet.org lists the legacy resource first. Only 3.6.0 includes
        // SemVer 2 versions, including dotted prereleases such as 1.0.0-dev.1.
        registration_base: resources
            .iter()
            .find(|r| r["@type"] == "RegistrationsBaseUrl/3.6.0")
            .and_then(|r| r["@id"].as_str())
            .or_else(|| pick_resource(resources, "RegistrationsBaseUrl", "RegistrationsBaseUrl"))
            .map(|s| s.trim_end_matches('/').to_string()),
        registration_aliases: registration_bases(resources),
        package_base: pick_resource(resources, "PackageBaseAddress/3.0.0", "PackageBaseAddress")
            .map(|s| s.trim_end_matches('/').to_string()),
        // Feeds advertise search under bare `SearchQueryService` and versioned
        // spellings (`/3.0.0-beta`, `/3.0.0-rc`, ...); the exact/prefix pair
        // covers all of them (#3130).
        search_base: pick_resource(resources, "SearchQueryService", "SearchQueryService")
            .map(|s| s.trim_end_matches('/').to_string()),
        autocomplete_base: pick_resource(
            resources,
            "SearchAutocompleteService",
            "SearchAutocompleteService",
        )
        .map(|s| s.trim_end_matches('/').to_string()),
    }
}

/// Record which step of a remote NuGet resolution failed, and against what
/// (#3899). A proxied failure otherwise reached the log only as the request's
/// final status, so a client-side "NotFound" on a registration page could not
/// be told apart from an unreachable upstream, an unadvertised resource or an
/// undecodable document. Both URLs are redacted (userinfo, query, fragment)
/// before they are logged. An upstream 404 is an ordinary answer (the package
/// or version does not exist) and logs at INFO; anything else at WARN.
fn log_upstream_failure(
    step: &'static str,
    repo_key: &str,
    upstream_url: &str,
    target: &str,
    response: &Response,
) {
    let upstream = crate::services::proxy_service::redact_url_for_diagnostics(upstream_url);
    let target = crate::services::proxy_service::redact_url_for_diagnostics(target);
    let status = response.status();
    if status == StatusCode::NOT_FOUND {
        info!(
            step,
            repo_key = %repo_key,
            upstream = %upstream,
            target = %target,
            status = status.as_u16(),
            "NuGet upstream resolution step answered not found"
        );
    } else {
        warn!(
            step,
            repo_key = %repo_key,
            upstream = %upstream,
            target = %target,
            status = status.as_u16(),
            "NuGet upstream resolution step failed"
        );
    }
}

/// [`log_upstream_failure`] as an `inspect_err` callback.
fn upstream_failure<'a>(
    step: &'static str,
    repo_key: &'a str,
    upstream_url: &'a str,
    target: &'a str,
) -> impl Fn(&Response) + Copy + 'a {
    move |response| log_upstream_failure(step, repo_key, upstream_url, target, response)
}

/// Resolve what protocol `upstream_url` speaks, memoized through the same
/// proxy-cache entry discovery already uses (`v3/index.json`), so a request
/// pays at most one probe per member.
///
/// A 404 on the service index is the definitive "no V3 here" signal; every
/// other failure propagates, so a transient error cannot silently downgrade a
/// V3 feed to V2.
async fn discover_upstream_protocol(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
) -> Result<UpstreamProtocol, Response> {
    let index_url = nuget_service_index_url(upstream_url);
    match proxy_helpers::proxy_fetch_capped_with_cache_key(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &index_url,
        "v3/index.json",
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
    )
    .await
    {
        Ok((content, _ct)) => Ok(upstream_protocol_from_index(&content, upstream_url)),
        Err(resp) if resp.status() == StatusCode::NOT_FOUND => Ok(UpstreamProtocol::V2 {
            base: v2_feed_base(upstream_url),
        }),
        Err(resp) => {
            log_upstream_failure("service_index", repo_key, upstream_url, &index_url, &resp);
            Err(resp)
        }
    }
}

/// How long a failed V3 probe may take before a virtual repository's member
/// counts as UNREACHABLE rather than as a V2 server that answered with an
/// error (#4327).
///
/// The proxy reports "the upstream answered 403" and "the upstream never
/// answered" the same way, so the time is the signal: a server that answers
/// 400, 401, 403 or 5xx does so quickly, while a host that does not answer
/// costs the full upstream timeout (60 s). Falling back to the V2 feed after
/// that would pay the timeout a second time, and members are walked one after
/// another, so one dead member would push a virtual feed past a NuGet client's
/// own timeout (100 s) where it used to answer, only without that member.
/// Heuristic on purpose: the precise fix is a proxy that reports "no answer"
/// separately, which is a change to a helper every format shares.
#[cfg(not(test))]
const MEMBER_PROBE_ANSWER_BUDGET: std::time::Duration = std::time::Duration::from_secs(5);
/// Lowered for tests so the slow-probe cases do not add a long sleep to CI;
/// still far above a local mock's fast answer.
#[cfg(test)]
const MEMBER_PROBE_ANSWER_BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

/// Whether a failed V3 probe still lets the V2 path be tried (#4327).
#[derive(Clone, Copy)]
enum ProbeFallback {
    /// A standalone remote: always, as since #4126. Before it this route never
    /// probed at all, so a slow probe must not start failing a V2 remote that
    /// works today.
    Always,
    /// A virtual repository's member: only if the upstream answered quickly.
    /// A member that does not answer is skipped, as it always was.
    IfAnsweredQuickly,
}

impl ProbeFallback {
    fn allows(self, probe_took: std::time::Duration) -> bool {
        match self {
            ProbeFallback::Always => true,
            ProbeFallback::IfAnsweredQuickly => probe_took < MEMBER_PROBE_ANSWER_BUDGET,
        }
    }
}

/// Fetch + parse the upstream service index for a Remote NuGet V3 repo.
async fn discover_upstream_resources(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
) -> Result<NugetUpstreamResources, Response> {
    let index_url = nuget_service_index_url(upstream_url);
    let (content, _ct) = proxy_helpers::proxy_fetch_capped_with_cache_key(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &index_url,      // absolute fetch path — passed through verbatim
        "v3/index.json", // clean, stable proxy-cache key
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
    )
    .await
    .inspect_err(upstream_failure(
        "service_index",
        repo_key,
        upstream_url,
        &index_url,
    ))?;
    let index: serde_json::Value = serde_json::from_slice(&content)
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "Upstream NuGet service index was not valid JSON",
            )
                .into_response()
        })
        .inspect_err(upstream_failure(
            "service_index_decode",
            repo_key,
            upstream_url,
            &index_url,
        ))?;
    Ok(parse_upstream_resources(&index))
}

/// The AK-facing registration/flat-container base URLs for `repo_key`.
fn ak_v3_bases(ak_base: &str, repo_key: &str) -> (String, String) {
    (
        format!("{}/nuget/{}/v3/registration", ak_base, repo_key),
        format!("{}/nuget/{}/v3/flatcontainer", ak_base, repo_key),
    )
}

/// Rewrite every upstream URL embedded in a proxied registration document
/// back to this proxy's routes so the client's follow-up requests
/// (`packageContent` downloads, registration page fetches) come through us
/// rather than hitting the upstream host directly. The advertised bases are
/// replaced by string, which works regardless of the document's shape (inline
/// or paged items); a feed that advertises no package base gets each leaf's
/// `packageContent` rebuilt onto our flat container. Pure and unit-testable.
fn rewrite_v3_registration(
    body: &str,
    resources: &NugetUpstreamResources,
    ak_base: &str,
    repo_key: &str,
) -> String {
    let (ak_reg, ak_flat) = ak_v3_bases(ak_base, repo_key);
    let package = resources.package_base.iter().map(|base| (base, &ak_flat));
    let registrations = resources
        .registration_base
        .iter()
        .chain(&resources.registration_aliases)
        .map(|base| (base, &ak_reg));
    let mut bases: Vec<(&str, &str)> = package
        .chain(registrations)
        .map(|(base, proxy)| (base.as_str(), proxy.as_str()))
        .collect();
    // Some feeds nest one base under another. The most specific base goes
    // first so a shorter one cannot consume the prefix of its links.
    bases.sort_by_key(|(base, _)| std::cmp::Reverse(base.len()));
    let mut out = replace_bases(body, &bases);
    // A registration-only upstream has no package base to substitute, so its
    // leaves' `packageContent` URL is the only download link the client gets.
    // Point it at this proxy so the download still goes through the proxy
    // cache, the scan gate and the configured credentials (#6645).
    if lacks_flat_container(resources) {
        if let Ok(mut document) = serde_json::from_str::<serde_json::Value>(&out) {
            if rewrite_registration_package_content(&mut document, &ak_flat) {
                out = document.to_string();
            }
        }
    }
    out
}

/// Replace each base in `text` by its proxy URL, trying `bases` in order. Only
/// the original text is searched, never a proxy URL that was just inserted.
fn replace_bases(text: &str, bases: &[(&str, &str)]) -> String {
    let Some((&(base, proxy), rest)) = bases.split_first() else {
        return text.to_string();
    };
    text.split(base)
        .map(|part| replace_bases(part, rest))
        .collect::<Vec<_>>()
        .join(proxy)
}

/// Point every registration leaf's `packageContent` at this proxy's flat
/// container. The leaf's `catalogEntry` carries the id and version the
/// flat-container route expects; a leaf that names neither is left as it is.
/// Returns whether any URL was rewritten.
fn rewrite_registration_package_content(document: &mut serde_json::Value, ak_flat: &str) -> bool {
    match document {
        serde_json::Value::Object(object) => {
            let mut changed = match registration_package_content_url(object, ak_flat) {
                Some(url) => {
                    object.insert("packageContent".to_string(), serde_json::Value::String(url));
                    true
                }
                None => false,
            };
            for value in object.values_mut() {
                changed |= rewrite_registration_package_content(value, ak_flat);
            }
            changed
        }
        serde_json::Value::Array(items) => {
            let mut changed = false;
            for item in items {
                changed |= rewrite_registration_package_content(item, ak_flat);
            }
            changed
        }
        _ => false,
    }
}

/// The AK flat-container URL for a leaf's `packageContent`, built from the
/// leaf's `catalogEntry` id and version (or the leaf's own), in the spelling
/// the flat-container route expects. `None` when the leaf is not a
/// package-content link, does not name both, or carries a value that would
/// inject path characters into the rewritten URL.
fn registration_package_content_url(
    object: &serde_json::Map<String, serde_json::Value>,
    ak_flat: &str,
) -> Option<String> {
    object.get("packageContent")?.as_str()?;
    let entry = object.get("catalogEntry");
    let field = |name: &str| {
        entry
            .and_then(|entry| entry.get(name))
            .or_else(|| object.get(name))
            .and_then(serde_json::Value::as_str)
    };
    flatcontainer_nupkg_url(ak_flat, field("id")?, field("version")?)
}

/// The `.nupkg` URL of a coordinate on this proxy's flat container, or `None`
/// when the id or version would inject path characters into it.
fn flatcontainer_nupkg_url(ak_flat: &str, id: &str, version: &str) -> Option<String> {
    let id = normalize_registration_package_id(id).ok()?;
    let version = flatcontainer_version(version);
    if version.is_empty()
        || version == "."
        || version == ".."
        || !version.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
    {
        return None;
    }
    Some(format!(
        "{ak_flat}/{id}/{version}/{}",
        build_nupkg_filename(&id, &version)
    ))
}

/// A standalone leaf document (`{id}/{version}.json`) usually names its
/// `catalogEntry` by URL only, so a `packageContent` that
/// [`rewrite_v3_registration`] could not rebuild takes its id and version from
/// the request path. Any other document is returned unchanged.
fn rewrite_standalone_leaf_package_content(
    body: String,
    ak_flat: &str,
    package_id_lower: &str,
    subpath_segments: &[&str],
) -> String {
    let [file] = subpath_segments else {
        return body;
    };
    let Some(url) = file
        .strip_suffix(".json")
        .and_then(|version| flatcontainer_nupkg_url(ak_flat, package_id_lower, version))
    else {
        return body;
    };
    let Ok(mut document) = serde_json::from_str::<serde_json::Value>(&body) else {
        return body;
    };
    match document.get_mut("packageContent") {
        Some(content) if !content.as_str().is_some_and(|c| c.starts_with(ak_flat)) => {
            *content = serde_json::Value::String(url);
            document.to_string()
        }
        _ => body,
    }
}

/// True when `resource_url`'s origin (host + effective port) matches the
/// configured `upstream_url`'s origin.
///
/// NuGet V3 discovers the `RegistrationsBaseUrl` / `PackageBaseAddress` bases
/// from the upstream *service index response*, then fetches from them carrying
/// the repo's configured upstream credentials (`apply_upstream_auth`, keyed by
/// repo). A malicious or compromised upstream service index could therefore
/// name an attacker-controlled host in those resources and have the proxy send
/// the configured credentials there (credential exfiltration, #2925). Pinning
/// the discovered bases to the operator-configured upstream origin keeps
/// credentialed fetches on the host the operator actually trusts.
///
/// Comparison is host + effective port (`port_or_known_default`, so an
/// `https`→`http` downgrade to the same host is also rejected because 443 ≠ 80)
/// and case-insensitive on the host.
///
/// How real feeds relate to this check is SPLIT by resource type (#3130):
///
/// * **Registration / flat-container**: nuget.org, GitHub Packages, Azure
///   DevOps Artifacts and other private feeds serve these from the same host
///   as their `index.json`, so origin-pinning them ([`guard_upstream_base`])
///   does not affect legitimate proxying.
/// * **Search**: nuget.org itself advertises `SearchQueryService` on sibling
///   hosts — `azuresearch-usnc.nuget.org` / `azuresearch-ussc.nuget.org` —
///   while its `index.json` lives on `api.nuget.org`. An off-origin search
///   base is therefore NOT refused; instead [`guard_search_base`] reports the
///   mismatch and the caller fetches it **without** the repo's configured
///   upstream credentials, preserving the #2925 invariant (credentials only
///   ever go to the operator-configured origin) without breaking search.
fn same_upstream_origin(upstream_url: &str, resource_url: &str) -> bool {
    match (
        reqwest::Url::parse(upstream_url),
        reqwest::Url::parse(resource_url),
    ) {
        (Ok(up), Ok(res)) => {
            up.host_str().map(str::to_ascii_lowercase)
                == res.host_str().map(str::to_ascii_lowercase)
                && up.port_or_known_default() == res.port_or_known_default()
        }
        _ => false,
    }
}

/// Resolve a discovered upstream base URL, rejecting a service index that omits
/// it, advertises a non-http(s) base, or points the base at a host other than
/// the configured upstream (#2925 — see [`same_upstream_origin`]).
///
/// The anti-SSRF hard block for the actual outbound request is enforced by the
/// proxy fetch layer's connect-time DNS guard (`is_blocked_resolved_ip`,
/// #1832/#2570), which is DNS-rebind safe — every remote-proxy download in the
/// codebase relies on it. A hostile upstream that points a base at a loopback /
/// link-local / cloud-metadata address is refused there, before any bytes are
/// read, for both the discovered registration/flat-container fetches here and
/// the V2 OData fetches below. The origin check added here is complementary: it
/// keeps the configured upstream *credentials* from being sent to any host the
/// service index names other than the configured upstream itself.
#[allow(clippy::result_large_err)]
fn guard_upstream_base(
    base: Option<&String>,
    upstream_url: &str,
    what: &str,
) -> Result<String, Response> {
    let base = require_http_base(base, what)?;
    if !same_upstream_origin(upstream_url, &base) {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!(
                "Upstream {what} points off the configured upstream host; \
                 refusing to send upstream credentials off-host"
            ),
        )
            .into_response());
    }
    Ok(base)
}

/// Presence + scheme validation shared by every discovered-base guard: the
/// service index must advertise the resource and it must be an http(s) URL.
#[allow(clippy::result_large_err)]
fn require_http_base(base: Option<&String>, what: &str) -> Result<String, Response> {
    let base = base.ok_or_else(|| {
        (
            StatusCode::BAD_GATEWAY,
            format!("Upstream NuGet feed advertises no {what}"),
        )
            .into_response()
    })?;
    if !(base.starts_with("http://") || base.starts_with("https://")) {
        return Err((
            StatusCode::BAD_GATEWAY,
            format!("Upstream {what} is not an http(s) URL"),
        )
            .into_response());
    }
    Ok(base.clone())
}

/// Resolve the discovered `SearchQueryService` base (#3130).
///
/// Unlike registration / flat-container ([`guard_upstream_base`]) an
/// off-origin search base is NOT refused: real feeds legitimately advertise
/// search on a sibling host (nuget.org's `index.json` on `api.nuget.org`
/// names `azuresearch-*.nuget.org`). The #2925 invariant — never send the
/// repo's configured upstream credentials to a host the operator did not
/// configure — is preserved by the caller instead: the returned `bool`
/// reports whether the base shares the configured upstream's origin, and an
/// off-origin base is fetched anonymously (no credentials loaded at all).
/// A missing or non-http(s) base is still refused.
#[allow(clippy::result_large_err)]
fn guard_search_base(
    base: Option<&String>,
    upstream_url: &str,
) -> Result<(String, bool), Response> {
    guard_off_origin_capable_base(base, upstream_url, "SearchQueryService")
}

/// [`guard_search_base`] for any resource feeds legitimately serve from a
/// sibling host — search and autocomplete (#3870) — naming `what` in the error.
#[allow(clippy::result_large_err)]
fn guard_off_origin_capable_base(
    base: Option<&String>,
    upstream_url: &str,
    what: &str,
) -> Result<(String, bool), Response> {
    let base = require_http_base(base, what)?;
    let same_origin = same_upstream_origin(upstream_url, &base);
    Ok((base, same_origin))
}

/// Proxy + rewrite an upstream V3 registration index for one remote upstream.
/// `fetch_repo_*`/`upstream_url` address the upstream (and own the proxy-cache
/// key); `client_repo_key` is the repo the client is talking to and is used to
/// build the rewritten AK URLs.
#[allow(clippy::too_many_arguments)]
async fn proxy_v3_registration(
    proxy: &crate::services::proxy_service::ProxyService,
    fetch_repo_id: uuid::Uuid,
    fetch_repo_key: &str,
    upstream_url: &str,
    package_id_lower: &str,
    ak_base: &str,
    client_repo_key: &str,
) -> Result<Response, Response> {
    let (rewritten, content_type) = fetch_v3_registration(
        proxy,
        fetch_repo_id,
        fetch_repo_key,
        upstream_url,
        package_id_lower,
        ak_base,
        client_repo_key,
    )
    .await?;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(
            CONTENT_TYPE,
            content_type.unwrap_or_else(|| "application/json".to_string()),
        )
        .body(Body::from(rewritten))
        .unwrap())
}

/// Fetch one upstream registration index with its URLs rewritten onto AK.
/// Split out of [`proxy_v3_registration`] so the virtual federation can merge
/// the document instead of forwarding it (#3980).
#[allow(clippy::too_many_arguments)]
async fn fetch_v3_registration(
    proxy: &crate::services::proxy_service::ProxyService,
    fetch_repo_id: uuid::Uuid,
    fetch_repo_key: &str,
    upstream_url: &str,
    package_id_lower: &str,
    ak_base: &str,
    client_repo_key: &str,
) -> Result<(String, Option<String>), Response> {
    // A V2 upstream has no registrations; synthesize the document from its
    // OData feed so a V3 client resolves versions and dependencies (#4122).
    if let UpstreamProtocol::V2 { base } =
        discover_upstream_protocol(proxy, fetch_repo_id, fetch_repo_key, upstream_url).await?
    {
        let entries = fetch_v2_entries(
            proxy,
            fetch_repo_id,
            fetch_repo_key,
            upstream_url,
            &base,
            &v2_find_by_id_odata(package_id_lower),
        )
        .await?;
        if entries.is_empty() {
            return Err((StatusCode::NOT_FOUND, "Package not found").into_response());
        }
        let document =
            registration_from_v2_entries(&entries, package_id_lower, ak_base, client_repo_key);
        return Ok((document.to_string(), Some("application/json".to_string())));
    }
    let resources =
        discover_upstream_resources(proxy, fetch_repo_id, fetch_repo_key, upstream_url).await?;
    let reg_base = guard_upstream_base(
        resources.registration_base.as_ref(),
        upstream_url,
        "RegistrationsBaseUrl",
    )
    .inspect_err(upstream_failure(
        "registration_base",
        fetch_repo_key,
        upstream_url,
        upstream_url,
    ))?;
    let fetch_url = registration_fetch_url(&reg_base, package_id_lower, &["index.json"])?;
    let cache_path = format!("v3/registration/{}/index.json", package_id_lower);
    let (content, content_type, _permit) = proxy_helpers::proxy_fetch_parsed_budgeted(
        proxy,
        fetch_repo_id,
        fetch_repo_key,
        upstream_url,
        &fetch_url,
        &cache_path,
        None,
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        RepositoryFormat::Nuget,
    )
    .await
    .inspect_err(upstream_failure(
        "registration_index",
        fetch_repo_key,
        upstream_url,
        &fetch_url,
    ))?;
    let body = String::from_utf8_lossy(&content);
    Ok((
        rewrite_v3_registration(&body, &resources, ak_base, client_repo_key),
        content_type,
    ))
}

/// The upstream URL of a registration document under `reg_base`: the package
/// id and each sub-path segment are appended as encoded path segments, so a
/// client-derived value can never add a query, a fragment or a `..` hop.
#[allow(clippy::result_large_err)]
fn registration_fetch_url(
    reg_base: &str,
    package_id_lower: &str,
    subpath_segments: &[&str],
) -> Result<String, Response> {
    let mut fetch_url = reqwest::Url::parse(reg_base).map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "Upstream NuGet registration base was not a valid URL",
        )
            .into_response()
    })?;
    fetch_url
        .path_segments_mut()
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "Upstream NuGet registration base cannot accept path segments",
            )
                .into_response()
        })?
        .pop_if_empty()
        .push(package_id_lower)
        .extend(subpath_segments);
    Ok(fetch_url.to_string())
}

fn normalize_registration_package_id(package_id: &str) -> Result<String, Response> {
    let package_id = package_id.to_ascii_lowercase();
    if package_id.is_empty()
        || package_id == "."
        || package_id == ".."
        || !package_id.chars().all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_')
        })
    {
        return Err((StatusCode::BAD_REQUEST, "Invalid NuGet package ID").into_response());
    }
    Ok(package_id)
}

fn parse_registration_subpath(subpath: &str) -> Result<Vec<&str>, Response> {
    let segments: Vec<&str> = subpath.split('/').collect();
    let valid = !segments.is_empty()
        && segments
            .last()
            .is_some_and(|segment| segment.ends_with(".json"))
        && segments.iter().all(|segment| {
            !segment.is_empty()
                && *segment != "."
                && *segment != ".."
                && !segment.contains(['\\', '?', '#', '%'])
                && !segment.chars().any(char::is_control)
        });
    if !valid {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid NuGet registration subpath",
        )
            .into_response());
    }
    Ok(segments)
}

#[allow(clippy::too_many_arguments)]
async fn proxy_v3_registration_subresource(
    proxy: &crate::services::proxy_service::ProxyService,
    fetch_repo_id: uuid::Uuid,
    fetch_repo_key: &str,
    upstream_url: &str,
    package_id_lower: &str,
    subpath_segments: &[&str],
    ak_base: &str,
    client_repo_key: &str,
) -> Result<Response, Response> {
    // A V2 upstream's registration is synthesized as one inline page (#4122),
    // so it never links a page this route could be asked for.
    let UpstreamProtocol::V3(resources) =
        discover_upstream_protocol(proxy, fetch_repo_id, fetch_repo_key, upstream_url).await?
    else {
        let response = (
            StatusCode::NOT_FOUND,
            "NuGet registration resource not found",
        )
            .into_response();
        log_upstream_failure(
            "registration_page_v2_upstream",
            fetch_repo_key,
            upstream_url,
            &subpath_segments.join("/"),
            &response,
        );
        return Err(response);
    };
    let reg_base = guard_upstream_base(
        resources.registration_base.as_ref(),
        upstream_url,
        "RegistrationsBaseUrl",
    )
    .inspect_err(upstream_failure(
        "registration_base",
        fetch_repo_key,
        upstream_url,
        upstream_url,
    ))?;
    let fetch_url = registration_fetch_url(&reg_base, package_id_lower, subpath_segments)?;
    let cache_path = format!(
        "v3/registration/{}/{}",
        package_id_lower,
        subpath_segments.join("/")
    );
    let (content, content_type, _permit) = proxy_helpers::proxy_fetch_parsed_budgeted(
        proxy,
        fetch_repo_id,
        fetch_repo_key,
        upstream_url,
        &fetch_url,
        &cache_path,
        None,
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        RepositoryFormat::Nuget,
    )
    .await
    .inspect_err(upstream_failure(
        "registration_page",
        fetch_repo_key,
        upstream_url,
        &fetch_url,
    ))?;
    let log_decode = upstream_failure(
        "registration_page_decode",
        fetch_repo_key,
        upstream_url,
        &fetch_url,
    );
    let body = std::str::from_utf8(&content)
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "Upstream NuGet registration response was not valid UTF-8",
            )
                .into_response()
        })
        .inspect_err(log_decode)?;
    serde_json::from_str::<serde_json::Value>(body)
        .map_err(|_| {
            (
                StatusCode::BAD_GATEWAY,
                "Upstream NuGet registration response was not valid JSON",
            )
                .into_response()
        })
        .inspect_err(log_decode)?;
    let mut rewritten = rewrite_v3_registration(body, &resources, ak_base, client_repo_key);
    if lacks_flat_container(&resources) {
        let (_, ak_flat) = ak_v3_bases(ak_base, client_repo_key);
        rewritten = rewrite_standalone_leaf_package_content(
            rewritten,
            &ak_flat,
            package_id_lower,
            subpath_segments,
        );
    }
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(
            CONTENT_TYPE,
            content_type.unwrap_or_else(|| "application/json".to_string()),
        )
        .body(Body::from(rewritten))
        .unwrap())
}

/// Build the normalized query string for an upstream V3 search fetch.
///
/// `q` is user-controlled free text, so it is percent-encoded — it must not be
/// able to smuggle extra query parameters or break out of the URL — and
/// lowercased (NuGet search is case-insensitive) so equivalent queries share
/// one upstream fetch/cache entry. Defaults are included explicitly so the
/// same effective query always yields the same string.
fn build_search_fetch_query(q: &str, skip: i64, take: i64, prerelease: bool) -> String {
    format!(
        "q={}&skip={}&take={}&prerelease={}",
        urlencoding::encode(&q.to_lowercase()),
        skip,
        take,
        prerelease
    )
}

/// Build the proxy-cache key for an upstream V3 search response.
///
/// Unlike registrations (keyed by package id alone), a search response depends
/// on **every** query parameter — a shared key would serve the first query's
/// cached results to every later query. The key therefore hashes the full
/// normalized parameter set ([`build_search_fetch_query`]); hashing (rather
/// than sanitizing the raw string into the key) prevents distinct queries from
/// colliding after filesystem-unsafe characters are squashed.
fn build_search_cache_key(q: &str, skip: i64, take: i64, prerelease: bool) -> String {
    let normalized = build_search_fetch_query(q, skip, take, prerelease);
    let digest = Sha256::digest(normalized.as_bytes());
    format!("v3/search/{:x}", digest)
}

/// Proxy an upstream V3 search query for one remote upstream and rewrite the
/// embedded upstream registration/flat-container URLs back to this proxy
/// (#3130). Returns the rewritten payload as JSON so callers can either serve
/// it directly (Remote repos) or merge it with local rows (Virtual repos).
///
/// The discovered `SearchQueryService` base goes through
/// [`guard_search_base`]: a same-origin base is fetched with the repo's
/// configured upstream credentials through the proxy cache exactly like
/// registration documents; an off-origin base (nuget.org's `azuresearch-*`)
/// is fetched WITHOUT credentials and WITHOUT the cache, preserving the #2925
/// invariant that configured upstream credentials only ever go to the
/// operator-configured origin.
#[allow(clippy::too_many_arguments)]
async fn proxy_v3_search(
    proxy: &crate::services::proxy_service::ProxyService,
    fetch_repo_id: uuid::Uuid,
    fetch_repo_key: &str,
    upstream_url: &str,
    query_term: &str,
    skip: i64,
    take: i64,
    prerelease: bool,
    ak_base: &str,
    client_repo_key: &str,
) -> Result<serde_json::Value, Response> {
    // A V2 feed advertises no `SearchQueryService`; its `Search()` verb is the
    // equivalent, projected into the V3 search shape (#4122).
    if let UpstreamProtocol::V2 { base } =
        discover_upstream_protocol(proxy, fetch_repo_id, fetch_repo_key, upstream_url).await?
    {
        // V2 Search() returns one row per package version, while V3 `take`
        // pages package ids. Do not send `$top`/`$skip` to the V2 feed: doing
        // so can truncate a package's version list before it is grouped. The
        // grouped V3 response is paged below instead.
        let odata = format!(
            "Search()?searchTerm='{}'&includePrerelease={}&semVerLevel=2.0.0",
            urlencoding::encode(query_term),
            prerelease
        );
        let entries = fetch_v2_entries_capped(
            proxy,
            fetch_repo_id,
            fetch_repo_key,
            upstream_url,
            &base,
            &odata,
            Some(MAX_V2_SEARCH_ENTRIES),
        )
        .await?;
        return Ok(search_from_v2_entries_paged(
            &entries,
            ak_base,
            client_repo_key,
            prerelease,
            skip,
            take,
        ));
    }
    let resources =
        discover_upstream_resources(proxy, fetch_repo_id, fetch_repo_key, upstream_url).await?;
    let (search_base, same_origin) =
        guard_search_base(resources.search_base.as_ref(), upstream_url)?;
    let fetch_url = format!(
        "{}?{}",
        search_base,
        build_search_fetch_query(query_term, skip, take, prerelease)
    );
    let (content, _content_type) = if same_origin {
        let cache_path = build_search_cache_key(query_term, skip, take, prerelease);
        proxy_helpers::proxy_fetch_capped_with_cache_key(
            proxy,
            fetch_repo_id,
            fetch_repo_key,
            upstream_url,
            &fetch_url,
            &cache_path,
            proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        )
        .await?
    } else {
        // Off-origin advertised search host: fetch anonymously and uncached.
        // Every cached-entry code path (single-flight refill, stale
        // revalidation) attaches the repo's configured credentials, so the
        // uncached anonymous fetch is the narrowest surface that provably
        // cannot carry them (#2925). The SSRF connect-time DNS guard and the
        // byte ceiling still apply.
        proxy_helpers::proxy_fetch_capped_anonymous(
            proxy,
            fetch_repo_id,
            fetch_repo_key,
            &fetch_url,
            proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        )
        .await?
    };
    let body = String::from_utf8_lossy(&content);
    let rewritten = rewrite_v3_registration(&body, &resources, ak_base, client_repo_key);
    serde_json::from_str(&rewritten).map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "Upstream NuGet search response was not valid JSON",
        )
            .into_response()
    })
}

/// Merge the registration pages of a virtual repository's remote members into
/// the leaves its local members contribute (#3980).
///
/// Returns the merged leaf list and the pages that could not be merged. A page
/// that inlines its leaves is folded in, deduped by version with the local
/// leaves winning; a page that only references its leaves by URL is passed
/// through unchanged, as the single-member proxy already did.
///
/// The merged leaves are ordered by version ascending, which is the order a
/// registration page declares and the order its `lower`/`upper` bounds assert.
/// Appending a remote member's leaves to the local ones in arrival order would
/// interleave versions arbitrarily and make both bounds wrong (the local half
/// arrives in `created_at` order, the remote half in whatever order upstream
/// paginated), so the sort is part of the merge rather than a caller's job.
fn merge_registration_leaves(
    local_leaves: Vec<serde_json::Value>,
    upstream_docs: &[serde_json::Value],
) -> (Vec<serde_json::Value>, Vec<serde_json::Value>) {
    let leaf_version = |leaf: &serde_json::Value| -> Option<String> {
        leaf.pointer("/catalogEntry/version")
            .and_then(serde_json::Value::as_str)
            .map(str::to_ascii_lowercase)
    };
    let mut seen: std::collections::HashSet<String> =
        local_leaves.iter().filter_map(leaf_version).collect();
    let mut leaves = local_leaves;
    let mut passthrough = Vec::new();
    for page in upstream_docs
        .iter()
        .filter_map(|doc| doc.get("items").and_then(serde_json::Value::as_array))
        .flatten()
    {
        let Some(inline) = page.get("items").and_then(serde_json::Value::as_array) else {
            passthrough.push(page.clone());
            continue;
        };
        for leaf in inline {
            // A leaf whose version cannot be read is kept: it is upstream's
            // shape to define, and dropping it would lose a version.
            if leaf_version(leaf).is_none_or(|version| seen.insert(version)) {
                leaves.push(leaf.clone());
            }
        }
    }
    leaves.sort_by(|a, b| {
        let key = |leaf: &serde_json::Value| leaf_version(leaf).unwrap_or_default();
        version_compare(&key(a), &key(b)).cmp(&0)
    });
    (leaves, passthrough)
}

/// One remote member's flat-container version list, or `None` when that member
/// does not know the package.
async fn remote_member_versions(
    proxy: &crate::services::proxy_service::ProxyService,
    member: &crate::models::repository::Repository,
    package_id_lower: &str,
) -> Option<Vec<String>> {
    let upstream_url = member.upstream_url.as_deref()?;
    remote_upstream_versions(
        proxy,
        member.id,
        &member.key,
        upstream_url,
        package_id_lower,
    )
    .await
    .ok()
    .flatten()
}

/// Every version one remote upstream holds for a package id, whichever
/// protocol it speaks (#4122). `Ok(None)` means the upstream does not know the
/// package; `Err` is a fetch or discovery failure the caller decides about.
async fn remote_upstream_versions(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    package_id_lower: &str,
) -> Result<Option<Vec<String>>, Response> {
    if let UpstreamProtocol::V2 { base } =
        discover_upstream_protocol(proxy, repo_id, repo_key, upstream_url).await?
    {
        let versions = v2_upstream_versions(
            proxy,
            repo_id,
            repo_key,
            upstream_url,
            &base,
            package_id_lower,
        )
        .await?;
        return Ok((!versions.is_empty()).then_some(versions));
    }
    Ok(v3_upstream_versions(proxy, repo_id, repo_key, upstream_url, package_id_lower).await)
}

/// The V3 flat-container version list, or `None` when the upstream does not
/// serve one for this id.
async fn v3_upstream_versions(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    package_id_lower: &str,
) -> Option<Vec<String>> {
    match registration_only_versions(proxy, repo_id, repo_key, upstream_url, package_id_lower).await
    {
        Ok(Some(versions)) => return Some(versions),
        Ok(None) => {}
        Err(_) => return None,
    }
    let sub_path = format!("{}/index.json", package_id_lower);
    let (fetch_url, cache_path) =
        flatcontainer_fetch_target(proxy, repo_id, repo_key, upstream_url, &sub_path)
            .await
            .ok()?;
    let (content, _content_type) = proxy_helpers::proxy_fetch_capped_with_cache_key(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &fetch_url,
        &cache_path,
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
    )
    .await
    .ok()?;
    let document: serde_json::Value = serde_json::from_slice(&content).ok()?;
    Some(
        document
            .get("versions")?
            .as_array()?
            .iter()
            .filter_map(serde_json::Value::as_str)
            .map(str::to_string)
            .collect(),
    )
}

/// Default and ceiling for the package-id autocomplete `take`, matching the
/// search route's paging.
const AUTOCOMPLETE_DEFAULT_TAKE: i64 = 20;
const AUTOCOMPLETE_MAX_TAKE: i64 = 100;

/// Query parameters of the V3 `SearchAutocompleteService`.
///
/// Two modes: with `id` the service lists that package's versions (`skip` and
/// `take` do not apply), without it it lists package ids matching `q`, paged
/// by `skip`/`take`.
#[derive(serde::Deserialize, Default)]
struct AutocompleteQuery {
    q: Option<String>,
    id: Option<String>,
    skip: Option<i64>,
    take: Option<i64>,
    prerelease: Option<bool>,
    #[serde(rename = "semVerLevel")]
    sem_ver_level: Option<String>,
}

impl AutocompleteQuery {
    /// `(skip, take)` for a package-id query, clamped so neither can reach SQL
    /// or an upstream negative, and `take` stays within the search ceiling.
    fn paging(&self) -> (i64, i64) {
        (
            self.skip.unwrap_or(0).max(0),
            self.take
                .unwrap_or(AUTOCOMPLETE_DEFAULT_TAKE)
                .clamp(0, AUTOCOMPLETE_MAX_TAKE),
        )
    }
}

/// The normalized upstream query for an autocomplete fetch. Only the
/// parameters of the requested mode are forwarded, so equivalent requests
/// share one cache key.
fn build_autocomplete_fetch_query(params: &AutocompleteQuery) -> String {
    let mut query = vec![format!("prerelease={}", params.prerelease.unwrap_or(false))];
    if let Some(id) = params.id.as_deref() {
        query.push(format!("id={}", urlencoding::encode(id)));
    } else {
        let (skip, take) = params.paging();
        query.push(format!(
            "q={}",
            urlencoding::encode(params.q.as_deref().unwrap_or_default())
        ));
        query.push(format!("skip={skip}&take={take}"));
    }
    if let Some(level) = params.sem_ver_level.as_deref() {
        query.push(format!("semVerLevel={}", urlencoding::encode(level)));
    }
    query.join("&")
}

/// Autocomplete answered from local rows: `(data, totalHits)`.
async fn local_autocomplete_data(
    db: &PgPool,
    repo_ids: &[uuid::Uuid],
    params: &AutocompleteQuery,
    held: HeldRows,
) -> Result<(Vec<String>, i64), Response> {
    let refused = held
        .left_out(db, repo_ids, params.id.as_deref())
        .await
        .map_err(IntoResponse::into_response)?;
    if let Some(package_id) = params.id.as_deref() {
        let mut versions: Vec<String> = sqlx::query_scalar(
            r#"
            SELECT DISTINCT version
            FROM artifacts
            WHERE repository_id = ANY($1::uuid[])
              AND is_deleted = false
              AND id <> ALL($3)
              AND LOWER(name) = LOWER($2)
              AND version IS NOT NULL
            "#,
        )
        .bind(repo_ids)
        .bind(package_id)
        .bind(&refused)
        .fetch_all(db)
        .await
        .map_err(crate::api::handlers::db_err)?;
        if !params.prerelease.unwrap_or(false) {
            versions.retain(|version| !is_prerelease_version(version));
        }
        versions.sort_by(|left, right| version_compare(left, right).cmp(&0));
        let total = versions.len() as i64;
        return Ok((versions, total));
    }

    let (skip, take) = params.paging();
    let pattern = build_nuget_search_pattern(params.q.as_deref().unwrap_or_default());
    let ids: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT MIN(name)
        FROM artifacts
        WHERE repository_id = ANY($1::uuid[])
          AND is_deleted = false
          AND id <> ALL($5)
          AND LOWER(name) LIKE $2 ESCAPE '\'
        GROUP BY LOWER(name)
        ORDER BY LOWER(name)
        LIMIT $3 OFFSET $4
        "#,
    )
    .bind(repo_ids)
    .bind(&pattern)
    .bind(take)
    .bind(skip)
    .bind(&refused)
    .fetch_all(db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    let total: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(DISTINCT LOWER(name))::bigint
        FROM artifacts
        WHERE repository_id = ANY($1::uuid[])
          AND is_deleted = false
          AND id <> ALL($3)
          AND LOWER(name) LIKE $2 ESCAPE '\'
        "#,
    )
    .bind(repo_ids)
    .bind(&pattern)
    .bind(&refused)
    .fetch_one(db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    let authored = catalog_display_ids(db, repo_ids, &ids).await;
    let ids = ids
        .iter()
        .map(|id| authored_or_stored(&authored, id))
        .collect();
    Ok((ids, total))
}

/// Append `additional` values not already present (case-insensitively), local
/// entries winning, until `data` holds `limit` values.
fn merge_autocomplete_data(
    data: &mut Vec<String>,
    additional: impl IntoIterator<Item = String>,
    limit: usize,
) {
    let mut seen: std::collections::HashSet<String> = data
        .iter()
        .map(|value| value.to_ascii_lowercase())
        .collect();
    for value in additional {
        if data.len() >= limit {
            break;
        }
        if seen.insert(value.to_ascii_lowercase()) {
            data.push(value);
        }
    }
}

/// The string entries of an upstream autocomplete document's `data` array.
fn autocomplete_strings(document: &serde_json::Value) -> Vec<String> {
    document
        .get("data")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|value| value.as_str().map(str::to_owned))
        .collect()
}

fn autocomplete_response(total_hits: i64, data: Vec<String>) -> Response {
    let body = serde_json::json!({ "totalHits": total_hits, "data": data });
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap()
}

/// Ask one upstream's `SearchAutocompleteService`.
///
/// `Ok(None)` when the upstream has no such service to ask — a V2 feed, or a
/// V3 feed whose service index does not advertise one. Autocomplete is an
/// optional V3 resource, so its absence is an empty answer, not a gateway
/// error. The base is guarded like search: nuget.org advertises it on the
/// `azuresearch-*` hosts, so an off-origin base is fetched anonymously and
/// uncached (#2925, #3130).
async fn proxy_v3_autocomplete(
    proxy: &crate::services::proxy_service::ProxyService,
    fetch_repo_id: uuid::Uuid,
    fetch_repo_key: &str,
    upstream_url: &str,
    params: &AutocompleteQuery,
) -> Result<Option<serde_json::Value>, Response> {
    let UpstreamProtocol::V3(resources) =
        discover_upstream_protocol(proxy, fetch_repo_id, fetch_repo_key, upstream_url).await?
    else {
        return Ok(None);
    };
    if resources.autocomplete_base.is_none() {
        return Ok(None);
    }
    let (autocomplete_base, same_origin) = guard_off_origin_capable_base(
        resources.autocomplete_base.as_ref(),
        upstream_url,
        "SearchAutocompleteService",
    )?;
    let query = build_autocomplete_fetch_query(params);
    let fetch_url = format!("{}?{}", autocomplete_base, query);
    let (content, _content_type) = if same_origin {
        let cache_path = format!("v3/autocomplete/{:x}", Sha256::digest(query.as_bytes()));
        proxy_helpers::proxy_fetch_capped_with_cache_key(
            proxy,
            fetch_repo_id,
            fetch_repo_key,
            upstream_url,
            &fetch_url,
            &cache_path,
            proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        )
        .await?
    } else {
        proxy_helpers::proxy_fetch_capped_anonymous(
            proxy,
            fetch_repo_id,
            fetch_repo_key,
            &fetch_url,
            proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        )
        .await?
    };
    serde_json::from_slice(&content).map(Some).map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "Upstream NuGet autocomplete response was not valid JSON",
        )
            .into_response()
    })
}

/// Extract the version objects a search result carries, adding its root
/// version as a fallback for feeds that omit the `versions` array.
fn search_version_items(entry: &serde_json::Value) -> Vec<serde_json::Value> {
    let mut items = entry
        .get("versions")
        .and_then(|versions| versions.as_array())
        .map(|versions| {
            versions
                .iter()
                .filter(|item| item.get("version").and_then(|v| v.as_str()).is_some())
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let Some(version) = entry.get("version").and_then(|v| v.as_str()) else {
        return items;
    };
    if items.iter().any(|item| {
        item.get("version")
            .and_then(|v| v.as_str())
            .is_some_and(|candidate| candidate.eq_ignore_ascii_case(version))
    }) {
        return items;
    }

    // Some upstream V3 search responses only expose the root version. Keep a
    // usable version object when that result is merged with another member.
    let mut item = serde_json::json!({"version": version});
    if let Some(id) = entry.get("@id") {
        item["@id"] = id.clone();
    }
    items.push(item);
    items
}

/// Merge the version lists of two results for the same package id.
fn merge_search_result_versions(
    target: &mut serde_json::Value,
    incoming: &serde_json::Value,
    prerelease: bool,
) {
    let mut versions = search_version_items(target);
    let mut seen: std::collections::HashSet<String> = versions
        .iter()
        .filter_map(|item| item.get("version").and_then(|v| v.as_str()))
        .map(str::to_ascii_lowercase)
        .collect();

    for item in search_version_items(incoming) {
        let Some(version) = item.get("version").and_then(|v| v.as_str()) else {
            continue;
        };
        if seen.insert(version.to_ascii_lowercase()) {
            versions.push(item);
        }
    }

    versions.sort_by(|a, b| {
        let a = a
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let b = b
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        version_compare(&a, &b).cmp(&0)
    });

    let version_strings: Vec<String> = versions
        .iter()
        .filter_map(|item| item.get("version").and_then(|v| v.as_str()))
        .map(str::to_string)
        .collect();
    if !version_strings.is_empty() {
        let latest = select_latest_version(&version_strings, prerelease);
        target["version"] = serde_json::Value::String(latest.to_string());
    }
    target["versions"] = serde_json::Value::Array(versions);
}

fn merge_upstream_search_data_with_prerelease(
    data: &mut Vec<serde_json::Value>,
    upstream: &serde_json::Value,
    take: usize,
    prerelease: bool,
) -> usize {
    let mut added = 0;
    let Some(entries) = upstream.get("data").and_then(|d| d.as_array()) else {
        return added;
    };
    for entry in entries {
        let Some(id) = entry.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        if let Some(index) = data.iter().position(|existing| {
            existing
                .get("id")
                .and_then(|v| v.as_str())
                .is_some_and(|existing_id| existing_id.eq_ignore_ascii_case(id))
        }) {
            // A duplicate still needs merging even when the package page has
            // reached `take`; otherwise a local/earlier member hides versions
            // contributed by a later member.
            merge_search_result_versions(&mut data[index], entry, prerelease);
        } else {
            // The page is full: a new id is dropped, but keep scanning, since
            // a later entry may still be a duplicate whose versions merge.
            if data.len() >= take {
                continue;
            }
            data.push(entry.clone());
            added += 1;
        }
    }
    added
}

// ---------------------------------------------------------------------------
// V2 upstream translated onto the V3 surface (#4122)
// ---------------------------------------------------------------------------

/// Parse the entries of a V2 OData feed (`FindPackagesById()`, `Search()`).
///
/// Entity expansion is off (quick-xml's default), and element names are matched
/// on their local name so the `d:`/`m:` prefixes a feed happens to use do not
/// matter. A malformed document yields the entries read so far rather than an
/// error: one bad entry at the end of a page must not hide the rest.
fn parse_v2_feed_entries(xml: &str) -> Vec<V2Entry> {
    use quick_xml::events::Event;

    #[derive(Default)]
    struct Current {
        id: String,
        version: String,
        authors: String,
        description: String,
        hash: Option<String>,
        size: i64,
    }

    let mut reader = quick_xml::Reader::from_str(xml);
    let mut entries = Vec::new();
    let mut current: Option<Current> = None;
    let mut field: Option<&'static str> = None;
    let mut text = String::new();
    loop {
        match reader.read_event() {
            Err(_) | Ok(Event::Eof) => break,
            Ok(Event::Start(element)) => {
                match element.local_name().as_ref() {
                    "entry" => current = Some(Current::default()),
                    "title" => field = Some("id"),
                    "Id" => field = Some("id"),
                    "Version" => field = Some("version"),
                    "Authors" => field = Some("authors"),
                    "Description" => field = Some("description"),
                    "PackageHash" => field = Some("hash"),
                    "PackageSize" => field = Some("size"),
                    _ => field = None,
                }
                text.clear();
            }
            Ok(Event::Text(t)) => {
                text.push_str(&t);
            }
            Ok(Event::CData(c)) => {
                text.push_str(&c);
            }
            Ok(Event::GeneralRef(e)) => {
                if let Ok(Some(resolved)) = e.resolve_char_ref() {
                    text.push(resolved);
                } else {
                    let name: &str = &e;
                    match name {
                        "amp" => text.push('&'),
                        "lt" => text.push('<'),
                        "gt" => text.push('>'),
                        "quot" => text.push('"'),
                        "apos" => text.push('\''),
                        _ => {}
                    }
                }
            }
            Ok(Event::End(element)) => {
                let local_name = element.local_name();
                let local_name_ref = local_name.as_ref();
                if let (Some(entry), Some(target)) = (current.as_mut(), field) {
                    let value = text.trim();
                    if !value.is_empty() {
                        match target {
                            // `<title>` comes first; a later `<d:Id>` is authoritative.
                            "id" => entry.id = value.to_string(),
                            "version" if entry.version.is_empty() => {
                                entry.version = value.to_string()
                            }
                            "authors" => entry.authors = value.to_string(),
                            "description" => entry.description = value.to_string(),
                            "hash" => entry.hash = Some(value.to_string()),
                            "size" => entry.size = value.parse().unwrap_or(0),
                            _ => {}
                        }
                    }
                }
                text.clear();
                field = None;
                if local_name_ref == "entry" {
                    if let Some(entry) = current.take() {
                        if !entry.id.is_empty() && !entry.version.is_empty() {
                            entries.push(V2Entry {
                                id: entry.id,
                                version: entry.version,
                                authors: entry.authors,
                                description: entry.description,
                                hash_sha256_b64: entry.hash,
                                size: entry.size,
                            });
                        }
                    }
                }
            }
            // Decl, Comment, PI, DocType and self-closing elements carry no
            // value; a comment inside a field must not drop the text before it.
            Ok(_) => {}
        }
    }
    entries
}

/// Extract the V2 OData continuation URL from one Atom feed page.
///
/// V2 feeds expose the next page as a feed-level Atom `<link rel="next"
/// href="..."/>`. Attribute values are normalized so the `&amp;` in an OData
/// `$skiptoken` becomes a real ampersand before the URL is resolved. A `<link>`
/// inside an `<entry>` describes that entry, not the feed, and is ignored.
fn parse_v2_next_link(xml: &str) -> Option<String> {
    use quick_xml::events::{BytesStart, Event};
    use quick_xml::{Reader, XmlVersion};

    fn attribute(element: &BytesStart<'_>, name: &str) -> Option<String> {
        element.attributes().flatten().find_map(|attribute| {
            (attribute.key.as_ref() == name)
                .then(|| {
                    attribute
                        .normalized_value(XmlVersion::Explicit1_0)
                        .ok()
                        .map(|value| value.into_owned())
                })
                .flatten()
        })
    }

    let mut reader = Reader::from_str(xml);
    let mut entry_depth = 0usize;
    loop {
        match reader.read_event() {
            Ok(Event::Start(element)) if element.local_name().as_ref() == "entry" => {
                entry_depth += 1;
            }
            Ok(Event::End(element)) if element.local_name().as_ref() == "entry" => {
                entry_depth = entry_depth.saturating_sub(1);
            }
            Ok(Event::Start(element)) | Ok(Event::Empty(element))
                if entry_depth == 0 && element.local_name().as_ref() == "link" =>
            {
                if attribute(&element, "rel").is_some_and(|rel| rel.eq_ignore_ascii_case("next")) {
                    return attribute(&element, "href");
                }
            }
            Err(_) | Ok(Event::Eof) => return None,
            _ => {}
        }
    }
}

/// Resolve and validate a V2 continuation URL before sending the upstream's
/// configured credentials to it. Continuations may be relative, but they must
/// stay on the configured upstream origin (same scheme, host and effective
/// port); the repository's upstream credentials are only ever sent there.
/// `Err` carries the reason a continuation is not followed.
fn resolve_v2_next_url(
    upstream_url: &str,
    current_url: &str,
    href: &str,
) -> Result<String, &'static str> {
    let next = reqwest::Url::parse(current_url)
        .and_then(|current| current.join(href))
        .map_err(|_| "continuation URL could not be resolved")?;
    let same_scheme =
        reqwest::Url::parse(upstream_url).is_ok_and(|upstream| upstream.scheme() == next.scheme());
    if !matches!(next.scheme(), "http" | "https")
        || !same_scheme
        || !same_upstream_origin(upstream_url, next.as_str())
    {
        return Err("continuation points off the configured upstream origin");
    }
    Ok(next.to_string())
}

/// Most upstream pages one translated V2 query reads. Each page is a
/// request on the client's path, so the walk is bounded; real feeds page at
/// 100 entries or more, so this covers packages with thousands of versions.
const MAX_V2_UPSTREAM_PAGES: usize = 20;

fn v2_continuation_cache_path(fetch_url: &str) -> String {
    format!("v2/continuation/{:x}", Sha256::digest(fetch_url.as_bytes()))
}

fn v2_odata_top_limit(odata: &str) -> Option<usize> {
    let query = odata.split_once('?')?.1;
    query.split('&').find_map(|part| {
        let (key, value) = part.split_once('=')?;
        let key = urlencoding::decode(key).ok()?;
        if !key.eq_ignore_ascii_case("$top") {
            return None;
        }
        urlencoding::decode(value).ok()?.parse().ok()
    })
}

/// Fetch and parse a V2 OData document, following bounded Atom continuation
/// links. `odata` is the verb plus query, e.g.
/// `FindPackagesById()?id='newtonsoft.json'`.
///
/// The first page keeps the historical cache key so existing entries remain
/// usable. Continuation pages get distinct keys based on their resolved URL;
/// otherwise every page would overwrite the first page's cache entry.
async fn fetch_v2_entries(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    base: &str,
    odata: &str,
) -> Result<Vec<V2Entry>, Response> {
    fetch_v2_entries_capped(proxy, repo_id, repo_key, upstream_url, base, odata, None).await
}

/// Most rows an unpaged V2 `Search()` walk keeps (#4976). The V3 search
/// projection sends no `$top`, since V2 rows are versions and V3 pages
/// packages, so without this cap the walk is bounded only by
/// [`MAX_V2_UPSTREAM_PAGES`] times the per-page byte ceiling, and an upstream
/// serving very dense pages could make one search hold and group a very large
/// row set. 2000 rows is 20 pages at the common page size of 100.
const MAX_V2_SEARCH_ENTRIES: usize = 2000;

/// [`fetch_v2_entries`] with an extra local row cap that is never sent
/// upstream. The effective limit is the smaller of `max_entries` and the
/// query's own `$top`.
async fn fetch_v2_entries_capped(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    base: &str,
    odata: &str,
    max_entries: Option<usize>,
) -> Result<Vec<V2Entry>, Response> {
    let first_url = format!("{}/{}", base.trim_end_matches('/'), odata);
    let mut next_url = Some(first_url);
    let mut entries = Vec::new();
    let mut seen_urls = std::collections::HashSet::new();
    // Paging is not a stable snapshot: an upstream that changes between pages
    // can repeat a row, so keep the first copy of each (id, version).
    let mut seen_entries = std::collections::HashSet::new();
    let entry_limit = match (v2_odata_top_limit(odata), max_entries) {
        (Some(top), Some(cap)) => Some(top.min(cap)),
        (top, cap) => top.or(cap),
    };
    if entry_limit == Some(0) {
        return Ok(entries);
    }
    let mut page = 0;

    while let Some(fetch_url) = next_url.take() {
        if page >= MAX_V2_UPSTREAM_PAGES {
            warn!(
                repo_key = %repo_key,
                upstream = %upstream_url,
                max_pages = MAX_V2_UPSTREAM_PAGES,
                "NuGet V2 upstream pagination reached its safety limit"
            );
            break;
        }
        if !seen_urls.insert(fetch_url.clone()) {
            warn!(
                repo_key = %repo_key,
                upstream = %upstream_url,
                "NuGet V2 upstream returned a repeated continuation URL"
            );
            break;
        }

        let cache_path = if page == 0 {
            format!("v2/{}", bounded_cache_segment(odata))
        } else {
            v2_continuation_cache_path(&fetch_url)
        };
        let (content, _content_type) = proxy_helpers::proxy_fetch_capped_with_cache_key(
            proxy,
            repo_id,
            repo_key,
            upstream_url,
            &fetch_url,
            &cache_path,
            proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        )
        .await?;
        let body = String::from_utf8_lossy(&content);
        entries.extend(parse_v2_feed_entries(&body).into_iter().filter(|entry| {
            seen_entries.insert((entry.id.to_lowercase(), entry.version.to_lowercase()))
        }));
        if let Some(limit) = entry_limit {
            if entries.len() >= limit {
                entries.truncate(limit);
                break;
            }
        }
        // A continuation that cannot be followed safely ends the walk with the
        // entries already read: the pages fetched so far are still correct,
        // and failing the whole request would turn a served first page into
        // a 502. A failed FETCH of a later page still fails the request below,
        // since silently dropping versions is the bug this loop fixes.
        next_url = match parse_v2_next_link(&body)
            .map(|href| resolve_v2_next_url(upstream_url, &fetch_url, &href))
        {
            None => None,
            Some(Ok(next)) => Some(next),
            Some(Err(reason)) => {
                warn!(
                    repo_key = %repo_key,
                    upstream = %upstream_url,
                    reason,
                    "NuGet V2 upstream continuation not followed; serving the pages already read"
                );
                None
            }
        };
        page += 1;
    }

    Ok(entries)
}

/// The V2 verb for "every version of this id". `semVerLevel` is sent because a
/// feed that understands it omits SemVer 2.0.0 versions without it.
fn v2_find_by_id_odata(package_id_lower: &str) -> String {
    format!(
        "FindPackagesById()?id='{}'&semVerLevel=2.0.0",
        urlencoding::encode(package_id_lower)
    )
}

/// Every version a V2 upstream holds for one package id.
async fn v2_upstream_versions(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    base: &str,
    package_id_lower: &str,
) -> Result<Vec<String>, Response> {
    let entries = fetch_v2_entries(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        base,
        &v2_find_by_id_odata(package_id_lower),
    )
    .await?;
    Ok(entries
        .into_iter()
        .filter(|entry| entry.id.eq_ignore_ascii_case(package_id_lower))
        .map(|entry| entry.version)
        .collect())
}

/// Build a V3 registration index out of V2 feed entries.
///
/// Every URL points back at AK's own routes for `client_repo_key`, so the
/// client's follow-up fetches come through the same repository it asked — and
/// the download it resolves translates back to V2 through
/// [`flatcontainer_fetch_target`].
fn registration_from_v2_entries(
    entries: &[V2Entry],
    package_id_lower: &str,
    ak_base: &str,
    client_repo_key: &str,
) -> serde_json::Value {
    let base = build_nuget_base_url(ak_base, client_repo_key);
    let leaves: Vec<serde_json::Value> = entries
        .iter()
        .filter(|entry| entry.id.eq_ignore_ascii_case(package_id_lower))
        .map(|entry| {
            let version = &entry.version;
            let content = format!(
                "{}/v3/flatcontainer/{}/{}/{}.{}.nupkg",
                base, package_id_lower, version, package_id_lower, version
            );
            serde_json::json!({
                "@id": format!("{}/v3/registration/{}/index.json#{}", base, package_id_lower, version),
                "catalogEntry": {
                    "@id": format!("{}/v3/registration/{}/index.json#{}", base, package_id_lower, version),
                    "id": entry.id,
                    "version": version,
                    "description": entry.description,
                    "authors": entry.authors,
                    "packageContent": content,
                    "listed": true,
                },
                "packageContent": content,
            })
        })
        .collect();
    let lower = leaves
        .first()
        .and_then(|leaf| leaf.pointer("/catalogEntry/version"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("0.0.0")
        .to_string();
    let upper = leaves
        .last()
        .and_then(|leaf| leaf.pointer("/catalogEntry/version"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("0.0.0")
        .to_string();
    serde_json::json!({
        "@id": format!("{}/v3/registration/{}/index.json", base, package_id_lower),
        "count": 1,
        "items": [{
            "@id": format!("{}/v3/registration/{}/index.json#page/0", base, package_id_lower),
            "count": leaves.len(),
            "lower": lower,
            "upper": upper,
            "items": leaves,
        }],
    })
}

/// Build a V3 search page out of V2 feed entries: one result per package id,
/// carrying every version and selecting the highest version for the root entry.
/// Paging is applied after grouping because a V2 feed returns one row per
/// version rather than one row per package.
fn search_from_v2_entries_paged(
    entries: &[V2Entry],
    ak_base: &str,
    client_repo_key: &str,
    prerelease: bool,
    skip: i64,
    take: i64,
) -> serde_json::Value {
    let base = build_nuget_base_url(ak_base, client_repo_key);
    let mut by_id: Vec<(String, Vec<String>, String)> = Vec::new();
    for entry in entries {
        match by_id
            .iter_mut()
            .find(|(id, _, _)| id.eq_ignore_ascii_case(&entry.id))
        {
            Some((_, versions, _)) => {
                if !versions
                    .iter()
                    .any(|version| version.eq_ignore_ascii_case(&entry.version))
                {
                    versions.push(entry.version.clone());
                }
            }
            None => by_id.push((
                entry.id.clone(),
                vec![entry.version.clone()],
                entry.description.clone(),
            )),
        }
    }
    let data: Vec<serde_json::Value> = by_id
        .iter()
        .map(|(id, versions, description)| {
            let latest = select_latest_version(versions, prerelease);
            let version_items = versions
                .iter()
                .map(|version| {
                    serde_json::json!({
                        "version": version,
                        "@id": format!("{}/v3/registration/{}/{}.json", base, id.to_lowercase(), version),
                    })
                })
                .collect::<Vec<_>>();
            serde_json::json!({
                "@id": format!("{}/v3/registration/{}/index.json", base, id.to_lowercase()),
                "@type": "Package",
                "registration": format!("{}/v3/registration/{}/index.json", base, id.to_lowercase()),
                "id": id,
                "version": latest,
                "description": description,
                "totalDownloads": 0,
                "versions": version_items,
            })
        })
        .collect();
    let total_hits = data.len();
    let start = skip.max(0) as usize;
    let page_size = take.max(0) as usize;
    let data = data
        .into_iter()
        .skip(start)
        .take(page_size)
        .collect::<Vec<_>>();
    serde_json::json!({ "totalHits": total_hits, "data": data })
}

/// Build an unpaged V2 search result for unit tests that exercise the
/// projection without HTTP paging.
#[cfg(test)]
fn search_from_v2_entries(
    entries: &[V2Entry],
    ak_base: &str,
    client_repo_key: &str,
    prerelease: bool,
) -> serde_json::Value {
    search_from_v2_entries_paged(entries, ak_base, client_repo_key, prerelease, 0, i64::MAX)
}

/// Answer one V2 OData verb from a V3 upstream (#4122).
///
/// The three verbs a Chocolatey / `nuget.exe` client issues map onto V3
/// documents: `FindPackagesById()` and `Packages(Id=,Version=)` onto the flat
/// container, `Search()` onto the search service. An unrecognised verb yields
/// an empty feed rather than an error — a V2 client handles "no results", and
/// the alternative is a 502 for a query the upstream simply has no equivalent
/// of. Size and hash are not carried: the V3 documents do not publish them,
/// and a client reads the bytes through the `src` URL, which resolves here.
#[allow(clippy::too_many_arguments)]
async fn v2_entries_from_v3_upstream(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    odata: &str,
    query: &str,
    ak_base: &str,
) -> Result<Vec<V2Entry>, Response> {
    let entry = |id: &str, version: &str, description: &str| V2Entry {
        id: id.to_string(),
        version: version.to_string(),
        authors: String::new(),
        description: description.to_string(),
        hash_sha256_b64: None,
        size: 0,
    };

    // `Packages(Id='x',Version='y')`: one coordinate.
    if odata.starts_with("Packages(") {
        let (id, version) = parse_packages_key(odata);
        let (Some(id), Some(version)) = (id, version) else {
            return Ok(Vec::new());
        };
        let versions =
            v3_upstream_versions(proxy, repo_id, repo_key, upstream_url, &id.to_lowercase())
                .await
                .unwrap_or_default();
        return Ok(versions
            .iter()
            .filter(|candidate| candidate.eq_ignore_ascii_case(&version))
            .map(|candidate| entry(&id, candidate, ""))
            .collect());
    }

    // `FindPackagesById()?id='x'`: every version of one id.
    if odata.eq_ignore_ascii_case("FindPackagesById()") {
        let Some(id) = odata_string_arg(query, "id") else {
            return Ok(Vec::new());
        };
        let versions =
            v3_upstream_versions(proxy, repo_id, repo_key, upstream_url, &id.to_lowercase())
                .await
                .unwrap_or_default();
        return Ok(versions
            .iter()
            .map(|version| entry(&id, version, ""))
            .collect());
    }

    // `Search()?searchTerm='q'`: the V3 search service, projected back.
    if odata.eq_ignore_ascii_case("Search()") || odata.eq_ignore_ascii_case("Packages()") {
        let term = odata_string_arg(query, "searchTerm").unwrap_or_default();
        let prerelease = query.contains("includePrerelease=true");
        let results = proxy_v3_search(
            proxy,
            repo_id,
            repo_key,
            upstream_url,
            &term,
            0,
            V2_SEARCH_TAKE,
            prerelease,
            ak_base,
            repo_key,
        )
        .await?;
        let empty = Vec::new();
        return Ok(results
            .get("data")
            .and_then(serde_json::Value::as_array)
            .unwrap_or(&empty)
            .iter()
            .filter_map(|result| {
                Some(entry(
                    result.get("id")?.as_str()?,
                    result.get("version")?.as_str()?,
                    result
                        .get("description")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default(),
                ))
            })
            .collect());
    }

    Ok(Vec::new())
}

/// One remote member's contribution to a virtual repository's V2 feed (#4021),
/// whichever protocol it speaks: a V2 member answers the verb directly, a V3
/// member is translated.
async fn remote_member_v2_entries(
    proxy: &crate::services::proxy_service::ProxyService,
    member: &crate::models::repository::Repository,
    upstream_url: &str,
    odata: &str,
    query: &str,
    ak_base: &str,
) -> Result<Vec<V2Entry>, Response> {
    // Only a positive V3 answer translates, exactly as for a standalone remote:
    // a probe that errors (a V2 server answering `index.json` with 400, 401,
    // 403 or 5xx) keeps the member's own V2 feed instead of dropping the
    // member from the virtual feed.
    //
    // A member whose probe fails SLOWLY did not answer at all; it is skipped as
    // before rather than asked again. See `MEMBER_PROBE_ANSWER_BUDGET`.
    let started = std::time::Instant::now();
    let probe = discover_upstream_protocol(proxy, member.id, &member.key, upstream_url).await;
    let probe = match probe {
        Err(resp) if !ProbeFallback::IfAnsweredQuickly.allows(started.elapsed()) => {
            return Err(resp);
        }
        other => other,
    };
    match probe {
        Ok(UpstreamProtocol::V2 { .. }) | Err(_) => {
            let base = v2_feed_base(upstream_url);
            let verb = match query.is_empty() {
                true => odata.to_string(),
                false => format!("{}?{}", odata, query),
            };
            fetch_v2_entries(proxy, member.id, &member.key, upstream_url, &base, &verb).await
        }
        Ok(UpstreamProtocol::V3(_)) => {
            v2_entries_from_v3_upstream(
                proxy,
                member.id,
                &member.key,
                upstream_url,
                odata,
                query,
                ak_base,
            )
            .await
        }
    }
}

/// Append `incoming` to `entries`, deduped case-insensitively by
/// `(id, version)`. Earlier entries win, so a hosted member's copy of a
/// coordinate beats a remote member's — the same "local wins" rule the V3
/// registration merge applies (#3980).
fn merge_v2_entries(entries: &mut Vec<V2Entry>, incoming: Vec<V2Entry>) {
    let mut seen: std::collections::HashSet<(String, String)> = entries
        .iter()
        .map(|e| (e.id.to_lowercase(), e.version.to_lowercase()))
        .collect();
    for entry in incoming {
        if entries.len() >= MAX_V2_FEED_ENTRIES {
            return;
        }
        if seen.insert((entry.id.to_lowercase(), entry.version.to_lowercase())) {
            entries.push(entry);
        }
    }
}

/// Ceiling on a merged V2 feed, matching the `LIMIT 500` the hosted half of
/// the same feed already applies.
const MAX_V2_FEED_ENTRIES: usize = 500;

/// Results a translated V2 `Search()` asks the V3 service for. The legacy feed
/// has no paging parameters this maps onto, and the hosted V2 feed is bounded
/// at 500 rows, so this stays well inside the same order.
const V2_SEARCH_TAKE: i64 = 100;

/// Resolve the upstream fetch URL and the stable proxy-cache key for a
/// flat-container `sub_path` (`{id}/index.json`, `{id}/{version}/{file}`).
///
/// NuGet V3 has no fixed layout, so the package-content base must come from the
/// upstream service index rather than being concatenated onto the configured
/// upstream URL (#2775). Extracted from [`proxy_v3_flatcontainer`] so the
/// verified `.nupkg` repair path (#2929) can buffer and hash the body itself
/// while still resolving its URL through exactly the same discovery — the
/// buffered repair that predated #2919 built the URL by concatenation and 404'd
/// against every real feed.
async fn flatcontainer_fetch_target(
    proxy: &crate::services::proxy_service::ProxyService,
    fetch_repo_id: uuid::Uuid,
    fetch_repo_key: &str,
    upstream_url: &str,
    sub_path: &str,
) -> Result<(String, String), Response> {
    match discover_upstream_protocol(proxy, fetch_repo_id, fetch_repo_key, upstream_url).await? {
        // No `PackageBaseAddress`, but registrations: the package is where its
        // leaf's `packageContent` says (#6645).
        UpstreamProtocol::V3(resources) if lacks_flat_container(&resources) => {
            registration_flatcontainer_target(
                proxy,
                fetch_repo_id,
                fetch_repo_key,
                upstream_url,
                &resources,
                sub_path,
            )
            .await
        }
        UpstreamProtocol::V3(resources) => {
            v3_flatcontainer_target(&resources, upstream_url, sub_path).inspect_err(
                upstream_failure("flatcontainer_base", fetch_repo_key, upstream_url, sub_path),
            )
        }
        // A V2 feed serves package content from `package/{id}/{version}`
        // (#4122). Cached under the key `v2_download` already uses, so a V2 and
        // a V3 client share one cached body instead of storing it twice.
        UpstreamProtocol::V2 { base } => {
            let (id, version, file) = split_flatcontainer_sub_path(sub_path)
                .ok_or_else(|| flatcontainer_v2_unsupported(sub_path))?;
            // A V2 feed has ONE object per coordinate, the package. Any other
            // file name (`{id}.nuspec`, a symbols package) would be answered
            // with the package bytes under that name, which also let a
            // `.nuspec` request stream the `.nupkg` past the scan gate
            // (#4102), warm from the very cache entry the gate refused.
            if !file.eq_ignore_ascii_case(&build_nupkg_filename(id, version)) {
                return Err(flatcontainer_v2_unsupported(sub_path));
            }
            Ok((
                format!(
                    "{}/package/{}/{}",
                    base.trim_end_matches('/'),
                    urlencoding::encode(id),
                    urlencoding::encode(version)
                ),
                v2_package_cache_path(id, version),
            ))
        }
    }
}

/// The fetch URL and cache key for `sub_path` on a V3 upstream: the advertised
/// PackageBaseAddress plus the sub-path, cached under the flat-container key.
fn v3_flatcontainer_target(
    resources: &NugetUpstreamResources,
    upstream_url: &str,
    sub_path: &str,
) -> Result<(String, String), Response> {
    let pkg_base = guard_upstream_base(
        resources.package_base.as_ref(),
        upstream_url,
        "PackageBaseAddress",
    )?;
    Ok((
        format!("{}/{}", pkg_base, sub_path),
        flatcontainer_cache_path(sub_path),
    ))
}

// ---------------------------------------------------------------------------
// A V3 upstream with registrations but no flat container (#6645)
// ---------------------------------------------------------------------------
//
// GitLab's group-level NuGet endpoint advertises `SearchQueryService` and
// `RegistrationsBaseUrl` but no `PackageBaseAddress`. A NuGet client copes: it
// reads the registrations and follows each leaf's `packageContent`. Artifact
// Keeper's own index always advertises a flat container, so a client uses it,
// and the proxy refused it ("advertises no PackageBaseAddress"). The flat
// container of such a repository is therefore served from the registrations,
// as a V2 upstream's is synthesized from its OData feed (#4122).

/// Registration pages followed for one package (nuget.org splits a package into
/// pages of 64 versions); a document naming more is read up to this many.
const MAX_REGISTRATION_PAGES: usize = 256;

/// Whether the flat container of this upstream has to be built from its
/// registrations: the index names registrations but no `PackageBaseAddress`.
fn lacks_flat_container(resources: &NugetUpstreamResources) -> bool {
    resources.package_base.is_none() && resources.registration_base.is_some()
}

/// One version of a package as a registration document lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RegistrationLeaf {
    /// Lower case, without build metadata: the form a client asks for.
    version: String,
    package_content: Option<String>,
}

/// What a registration index holds: the leaves of the pages that carry their
/// items inline, and the URLs of the pages that do not.
#[derive(Debug, Default, PartialEq, Eq)]
struct RegistrationIndex {
    leaves: Vec<RegistrationLeaf>,
    linked_pages: Vec<String>,
}

/// The version a flat container names: lower case, build metadata dropped,
/// normalized to NuGet's canonical form when possible. NuGet clients normalize
/// a version before building the download URL (`1.0` becomes `1.0.0`), so the
/// version list and the leaf rewrite must use the same spelling the client
/// will request.
fn flatcontainer_version(version: &str) -> String {
    let trimmed = version
        .split('+')
        .next()
        .unwrap_or(version)
        .trim()
        .to_ascii_lowercase();
    crate::formats::nuget::NugetHandler::normalized_version(&trimmed).unwrap_or(trimmed)
}

/// A registration leaf (`catalogEntry.version`, `packageContent`), or `None`
/// for an object that names no version.
fn parse_registration_leaf(leaf: &serde_json::Value) -> Option<RegistrationLeaf> {
    let entry = leaf.get("catalogEntry");
    let version = entry
        .and_then(|entry| entry.get("version"))
        .or_else(|| leaf.get("version"))
        .and_then(serde_json::Value::as_str)?;
    let package_content = leaf
        .get("packageContent")
        .or_else(|| entry.and_then(|entry| entry.get("packageContent")))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string);
    Some(RegistrationLeaf {
        version: flatcontainer_version(version),
        package_content,
    })
}

/// The leaves of a registration page document (the `items` of a page).
fn parse_registration_page(page: &serde_json::Value) -> Vec<RegistrationLeaf> {
    page.get("items")
        .and_then(serde_json::Value::as_array)
        .map(|items| items.iter().filter_map(parse_registration_leaf).collect())
        .unwrap_or_default()
}

/// A registration index: each page either carries its leaves inline or only
/// names its URL.
fn parse_registration_index(index: &serde_json::Value) -> RegistrationIndex {
    let mut parsed = RegistrationIndex::default();
    let pages = index
        .get("items")
        .and_then(serde_json::Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    for page in pages {
        if page.get("items").is_some() {
            parsed.leaves.extend(parse_registration_page(page));
        } else if let Some(url) = page.get("@id").and_then(serde_json::Value::as_str) {
            parsed.linked_pages.push(url.to_string());
        }
    }
    parsed
}

/// The proxy-cache key of a linked registration page. A page under the
/// package's registration takes the key the registration route gives it
/// (`proxy_v3_registration_subresource`), so a client's page request and this
/// read share one entry. Any other URL is hashed, so a page that moves to
/// another range never answers from another page's entry, under a prefix the
/// registration route cannot produce.
fn registration_page_cache_path(reg_base: &str, package_id_lower: &str, page_url: &str) -> String {
    let prefix = format!("{}/{}/", reg_base.trim_end_matches('/'), package_id_lower);
    if let Some(subpath) = page_url
        .strip_prefix(&prefix)
        .filter(|subpath| parse_registration_subpath(subpath).is_ok())
    {
        return format!("v3/registration/{}/{}", package_id_lower, subpath);
    }
    let digest = hex::encode(Sha256::digest(page_url.as_bytes()));
    format!(
        "v3/registration-page/{}/{}.json",
        package_id_lower,
        &digest[..16]
    )
}

/// The leaves of a package in an upstream's registrations: the inline ones,
/// then linked page by linked page until `has_enough`. The registration index is cached under the key the registration
/// route uses, so a client's registration request and this read share it.
async fn registration_leaves(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    resources: &NugetUpstreamResources,
    package_id_lower: &str,
    has_enough: impl Fn(&[RegistrationLeaf]) -> bool,
) -> Result<Vec<RegistrationLeaf>, Response> {
    let reg_base = guard_upstream_base(
        resources.registration_base.as_ref(),
        upstream_url,
        "RegistrationsBaseUrl",
    )
    .inspect_err(upstream_failure(
        "registration_base",
        repo_key,
        upstream_url,
        upstream_url,
    ))?;
    let index_url = registration_fetch_url(&reg_base, package_id_lower, &["index.json"])?;
    let (content, _content_type, permit) = proxy_helpers::proxy_fetch_parsed_budgeted(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &index_url,
        &format!("v3/registration/{}/index.json", package_id_lower),
        None,
        proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        RepositoryFormat::Nuget,
    )
    .await
    .inspect_err(upstream_failure(
        "registration_index",
        repo_key,
        upstream_url,
        &index_url,
    ))?;
    let invalid_json = |step: &'static str, target: &str| {
        let response = (
            StatusCode::BAD_GATEWAY,
            "Upstream NuGet registration was not valid JSON",
        )
            .into_response();
        log_upstream_failure(step, repo_key, upstream_url, target, &response);
        response
    };
    let document: serde_json::Value = serde_json::from_slice(&content)
        .map_err(|_| invalid_json("registration_index_decode", &index_url))?;
    let RegistrationIndex {
        mut leaves,
        linked_pages,
    } = parse_registration_index(&document);
    // Each page reserves its own share of the metadata budget; waiting for one
    // while holding the index's could deadlock concurrent requests.
    drop((content, document, permit));
    for page_url in linked_pages.iter().take(MAX_REGISTRATION_PAGES) {
        if has_enough(&leaves) {
            break;
        }
        // A page URL names the host the request goes to, so it is held to the
        // configured upstream's origin like every other discovered base.
        guard_upstream_base(Some(page_url), upstream_url, "registration page").inspect_err(
            upstream_failure("registration_page_base", repo_key, upstream_url, page_url),
        )?;
        let (page, _content_type, _permit) = proxy_helpers::proxy_fetch_parsed_budgeted(
            proxy,
            repo_id,
            repo_key,
            upstream_url,
            page_url,
            &registration_page_cache_path(&reg_base, package_id_lower, page_url),
            None,
            proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
            RepositoryFormat::Nuget,
        )
        .await
        .inspect_err(upstream_failure(
            "registration_page",
            repo_key,
            upstream_url,
            page_url,
        ))?;
        let page: serde_json::Value = serde_json::from_slice(&page)
            .map_err(|_| invalid_json("registration_page_decode", page_url))?;
        leaves.extend(parse_registration_page(&page));
    }
    if linked_pages.len() > MAX_REGISTRATION_PAGES && !has_enough(&leaves) {
        warn!(
            repo_key = %repo_key,
            package = %package_id_lower,
            pages = linked_pages.len(),
            "NuGet registration has more than {MAX_REGISTRATION_PAGES} pages; \
             versions on the remaining ones are not served"
        );
    }
    Ok(leaves)
}

/// The versions of `package_id_lower` for an upstream whose flat container is
/// built from its registrations, oldest first. `None` when the upstream
/// serves a flat container (or is V2), so the caller takes its usual path; a
/// package the registrations do not list is a 404.
async fn registration_only_versions(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    package_id_lower: &str,
) -> Result<Option<Vec<String>>, Response> {
    let UpstreamProtocol::V3(resources) =
        discover_upstream_protocol(proxy, repo_id, repo_key, upstream_url).await?
    else {
        return Ok(None);
    };
    if !lacks_flat_container(&resources) {
        return Ok(None);
    }
    let leaves = registration_leaves(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &resources,
        package_id_lower,
        |_| false,
    )
    .await?;
    let mut versions: Vec<String> = leaves.into_iter().map(|leaf| leaf.version).collect();
    versions.sort_by(|a, b| version_compare(a, b).cmp(&0));
    versions.dedup();
    if versions.is_empty() {
        return Err((StatusCode::NOT_FOUND, "Package not found").into_response());
    }
    Ok(Some(versions))
}

/// The fetch URL and cache key of a `.nupkg` for an upstream whose flat
/// container is built from its registrations: the `packageContent` of the
/// version's leaf, which must lie on the configured upstream's origin (#2925:
/// the repository's credentials go to no other host). Any other file of the
/// coordinate has no equivalent in a registration.
///
/// Unlike a feed with a `PackageBaseAddress`, the URL is only known from the
/// registration, so it is looked up before the package cache: a cached
/// `.nupkg` is a 404 once the upstream registration drops its version.
async fn registration_flatcontainer_target(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    resources: &NugetUpstreamResources,
    sub_path: &str,
) -> Result<(String, String), Response> {
    let not_found = || (StatusCode::NOT_FOUND, "Package not found").into_response();
    let (id, version, file) = split_flatcontainer_sub_path(sub_path).ok_or_else(not_found)?;
    if !file.eq_ignore_ascii_case(&build_nupkg_filename(id, version)) {
        return Err(not_found());
    }
    let wanted = flatcontainer_version(version);
    let is_wanted = |leaf: &RegistrationLeaf| leaf.version == wanted;
    let leaves = registration_leaves(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        resources,
        id,
        |leaves| leaves.iter().any(is_wanted),
    )
    .await?;
    let content = leaves
        .into_iter()
        .find(is_wanted)
        .and_then(|leaf| leaf.package_content)
        .ok_or_else(|| (StatusCode::NOT_FOUND, "Package version not found").into_response())?;
    let fetch_url = guard_upstream_base(Some(&content), upstream_url, "packageContent")
        .inspect_err(upstream_failure(
            "registration_package_content",
            repo_key,
            upstream_url,
            &content,
        ))?;
    Ok((fetch_url, flatcontainer_cache_path(sub_path)))
}

/// Split `{id}/{version}/{file}` out of a flat-container sub-path. `None` for
/// any other shape — a version LIST (`{id}/index.json`) has no V2 equivalent
/// object and is synthesized by `flatcontainer_versions` instead.
fn split_flatcontainer_sub_path(sub_path: &str) -> Option<(&str, &str, &str)> {
    let mut parts = sub_path.split('/');
    let id = parts.next()?;
    let version = parts.next()?;
    let file = parts.next()?;
    if parts.next().is_some() || id.is_empty() || version.is_empty() || file.is_empty() {
        return None;
    }
    Some((id, version, file))
}

#[allow(clippy::result_large_err)]
fn flatcontainer_v2_unsupported(sub_path: &str) -> Response {
    tracing::debug!(
        sub_path = %sub_path,
        "flat-container sub-path has no V2 upstream equivalent"
    );
    (StatusCode::NOT_FOUND, "Package not found").into_response()
}

/// Proxy-cache path for a flat-container object — the key both the primary
/// Remote arm and the repair arms cache under. Factored out so the #2921
/// cache-to-storage copy cannot drift from the key the fetches write.
///
/// Goes through [`nuget_proxy_serve_key`], the shared `(cache_key, scannable)`
/// helper (#4365 item 1), like every NuGet package cache key.
fn flatcontainer_cache_path(sub_path: &str) -> String {
    nuget_proxy_serve_key(&format!("v3/flatcontainer/{}", sub_path)).cache_key
}

/// The `{id}/{version}/{file}` flat-container sub-path of one package file,
/// spelled all-lowercase whatever case the client asked in.
///
/// The NuGet V3 flat container defines every segment of a package path as
/// lowercase (the id, the normalized version and the `{id}.{version}.nupkg`
/// file name), and nuget.org serves no other spelling. Lowercasing only the
/// id sent a mixed-case file name upstream verbatim, which 404ed (#4528), and
/// keyed the cache differently from the lowercase spelling of the same file.
/// Every spelling now maps to one upstream URL and one cache entry; real
/// clients already send lowercase, so their paths and keys are unchanged.
fn flatcontainer_package_sub_path(id: &str, version: &str, filename: &str) -> String {
    format!(
        "{}/{}/{}",
        id.to_lowercase(),
        version.to_lowercase(),
        filename.to_lowercase()
    )
}

/// Proxy-cache path for a package fetched from a V2 feed's
/// `package/{id}/{version}` route (#4122), through the shared helper.
fn v2_package_cache_path(id_lower: &str, version: &str) -> String {
    nuget_proxy_serve_key(&format!(
        "v2/package/{}/{}/package.nupkg",
        id_lower, version
    ))
    .cache_key
}

/// Best-effort re-materialization of a Remote row's missing storage object
/// from the already-committed proxy-cache body (#2921).
///
/// The #2919 streaming repair warms the SHARED proxy cache under
/// `v3/flatcontainer/...` — a different key namespace from the row's own
/// `artifacts.storage_key` — and since #1278 proxy-cached content is
/// deliberately not recorded in `artifacts`, nothing else ever healed the
/// row. Every subsystem that reads `storage_key` directly (vulnerability
/// scanning, quality gates, peer replication, promotion, signing,
/// backup/export, the NuGet V2 OData download) therefore kept seeing a
/// missing blob permanently. Copying the warm cache body back to the row's
/// key closes that gap with no upstream traffic.
///
/// Returns the copied byte count, or `None` on a cold/ineligible cache entry
/// or any storage failure — the caller then falls back to the streaming
/// repair unchanged (which warms the cache so the next request completes the
/// heal).
async fn rematerialize_row_blob_from_proxy_cache(
    proxy: &crate::services::proxy_service::ProxyService,
    repo_key: &str,
    cache_path: &str,
    storage: &dyn crate::storage::StorageBackend,
    artifact_id: uuid::Uuid,
    dest_key: &str,
) -> Option<i64> {
    let (stream, _sidecar_size) = match proxy.open_committed_cache_body(repo_key, cache_path).await
    {
        Ok(Some(v)) => v,
        Ok(None) => return None,
        Err(e) => {
            tracing::debug!(
                artifact_id = %artifact_id,
                cache_path = %cache_path,
                error = %e,
                "proxy-cache read failed during row blob re-materialization"
            );
            return None;
        }
    };
    match storage.put_stream(dest_key, stream).await {
        Ok(res) => {
            tracing::info!(
                artifact_id = %artifact_id,
                storage_key = %dest_key,
                bytes = res.bytes_written,
                "re-materialized missing artifact blob from the warm proxy cache"
            );
            Some(res.bytes_written as i64)
        }
        Err(e) => {
            tracing::warn!(
                artifact_id = %artifact_id,
                storage_key = %dest_key,
                error = %e,
                "failed to re-materialize artifact blob from the proxy cache; \
                 falling back to the streaming repair"
            );
            None
        }
    }
}

/// Byte ceiling on a *verified* (buffered) `.nupkg` repair (#2929).
///
/// The unverified repair streams and is therefore unbounded by design. A
/// verified repair cannot stream — the digest is only known once the last byte
/// has arrived — so it has to hold the body, and holding an unbounded body is
/// how a repair path becomes a memory-exhaustion primitive (#2928). 128 MiB
/// covers the large native-runtime packages that motivated #2919
/// (`Microsoft.CodeAnalysis.*`, `Microsoft.ML.*`, `SkiaSharp.NativeAssets.*`)
/// while staying far below the buffered proxy-scan ceiling the process already
/// tolerates. Exceeding it is a hard error, never a silent downgrade to an
/// unverified stream: see the repair arm in `flatcontainer_download`.
const VERIFIED_NUPKG_REPAIR_MAX_BYTES: usize = 128 * 1024 * 1024;

// ---------------------------------------------------------------------------
// #4102: scan-on-proxy for `.nupkg` downloads (on the #4098 generic gate)
// ---------------------------------------------------------------------------

/// Refuse a proxied NuGet coordinate the upstream request could read as a
/// different file than the one classified and cached (#4102).
///
/// The id, version and file name arrive DECODED from the route and are joined
/// into the upstream URL as they are. An encoded `/` (`%2F`) adds a path
/// segment, and a `?` or `#` turns the rest into a query or fragment, so
/// `GET .../flatcontainer/{id}%2F{version}%2F{file}.nupkg%23/index.json` used
/// to fetch the `.nupkg` itself through the METADATA route, which serves its
/// body verbatim and never reaches the scan gate. Each segment must be one
/// path segment (no `/` or `\`, not `.` or `..`) and pass the shared
/// [`reject_ambiguous_proxy_path`](crate::api::handlers::maven::reject_ambiguous_proxy_path)
/// rule Maven and sbt use (`?`, `#`, `;`, `%`, space, control characters, a
/// trailing `.`). No valid NuGet id, version or package file name contains
/// any of them. Applied to Remote and Virtual repositories only: a hosted
/// repository answers from its own rows and never builds an upstream URL.
#[allow(clippy::result_large_err)]
fn reject_ambiguous_nuget_coordinate(segments: &[&str]) -> Result<(), Response> {
    for segment in segments {
        if segment.is_empty()
            || *segment == "."
            || *segment == ".."
            || segment.contains(['/', '\\'])
        {
            return Err(crate::error::AppError::Validation(
                "NuGet package id, version and file name must each be one path segment".to_string(),
            )
            .into_response());
        }
        crate::api::handlers::maven::reject_ambiguous_proxy_path(segment)?;
    }
    Ok(())
}

/// [`reject_ambiguous_nuget_coordinate`] for a Remote or Virtual repository;
/// a no-op for a hosted one.
#[allow(clippy::result_large_err)]
fn reject_ambiguous_proxied_coordinate(repo: &RepoInfo, segments: &[&str]) -> Result<(), Response> {
    if repo.repo_type == RepositoryType::Remote || repo.repo_type == RepositoryType::Virtual {
        return reject_ambiguous_nuget_coordinate(segments);
    }
    Ok(())
}

/// Whether a flat-container file goes through the scan gate (#4102). Every
/// file does except the `.nuspec` manifest, which is metadata: it names the
/// package's dependencies, each graded when its own `.nupkg` is pulled.
/// Deciding by exclusion means an unexpected file name is scanned rather than
/// passed through.
fn nuget_file_is_scanned(filename: &str) -> bool {
    !filename.to_ascii_lowercase().ends_with(".nuspec")
}

/// The canonical `(cache_key, scannable)` decision for a NuGet flat-container
/// or V2 package cache path (#4365 item 1): [`nuget_file_is_scanned`] on the
/// cache key's file name.
fn nuget_proxy_serve_key(cache_path: &str) -> crate::services::proxy_service::ProxyServeKey {
    crate::services::proxy_service::proxy_serve_key(cache_path, nuget_file_is_scanned)
}

/// What a proxied `.nupkg` is served as (#3003 for #4102), from the REQUEST:
/// the requested id (lowercased) and version. It is pinned only when the
/// package's own `.nuspec` agrees, through the one agreement rule every
/// ecosystem uses ([`pin_agrees_with_content`](crate::services::scanner_service::pin_agrees_with_content),
/// which compares NuGet ids case-insensitively and versions in NuGet's
/// normalized form). Anything else is unestablished: a package served under a
/// coordinate it does not declare, bytes that are not a readable `.nupkg`, or
/// a file the flat container should not hold, cannot be graded as the package
/// the client asked for (fail-closed 423, fail-open loudly pending).
///
/// A symbols package (`.snupkg`, served from the flat container by private
/// feeds) is the exception: it carries `.pdb` files, nothing a build loads,
/// and no pinnable `.nuspec` identity the engine would grade, so requiring
/// one would withhold every symbols package under fail-closed for good. It is
/// scanned with no identity pin (`NotApplicable`): a vulnerable verdict on its
/// bytes still blocks, exactly like a Maven jar without `pom.properties`.
fn nupkg_identity(
    filename: &str,
    id_lower: &str,
    version: &str,
    bytes: &bytes::Bytes,
) -> proxy_helpers::ProxyScanIdentity {
    use crate::services::scanner_service::{hosted_upload_pin, pin_agrees_with_content};
    if filename.to_ascii_lowercase().ends_with(".snupkg") {
        return proxy_helpers::ProxyScanIdentity::NotApplicable;
    }
    match hosted_upload_pin("nuget", filename, id_lower, Some(version)) {
        Some(pin) if pin_agrees_with_content(bytes, &pin, filename) => {
            proxy_helpers::ProxyScanIdentity::Established(pin)
        }
        _ => proxy_helpers::ProxyScanIdentity::Unestablished,
    }
}

/// The NuGet rule for a stored `.nupkg` row of a scanning Remote (#5076):
/// [`nupkg_identity`], the rule the proxied package is gated under, in the
/// shape the stored-row gate takes.
struct StoredNupkg<'a> {
    id_lower: &'a str,
    version: &'a str,
}

impl crate::api::handlers::proxy_scan_archive::ArchiveKind for StoredNupkg<'_> {
    const LABEL: &'static str = "nuget package";
    const CONTENT_TYPE: &'static str = "application/octet-stream";

    fn requested(&self) -> String {
        format!("{}@{}", self.id_lower, self.version)
    }

    fn identity(
        &self,
        filename: &str,
        bytes: &bytes::Bytes,
    ) -> crate::api::handlers::proxy_scan_archive::ArchiveIdentity {
        use crate::api::handlers::proxy_scan_archive::ArchiveIdentity;
        match nupkg_identity(filename, self.id_lower, self.version, bytes) {
            proxy_helpers::ProxyScanIdentity::Established(pin) => ArchiveIdentity::Pinned(pin),
            proxy_helpers::ProxyScanIdentity::NotApplicable => ArchiveIdentity::ContentGraded,
            proxy_helpers::ProxyScanIdentity::Unestablished
            | proxy_helpers::ProxyScanIdentity::Misnamed => ArchiveIdentity::Disagrees(
                "the package's .nuspec does not declare the requested id and version".to_string(),
            ),
        }
    }
}

/// The name a stored NuGet row is gated under (#5076): the requested file
/// name when the proxied gate scans it, otherwise the row's own `.nupkg`
/// name. A flat-container row is looked up by id and version alone, so a
/// request for the `.nuspec` would otherwise serve the package bytes under a
/// name the gate skips.
fn stored_nupkg_gate_name(filename: &str, id_lower: &str, version: &str) -> String {
    if nuget_file_is_scanned(filename) {
        filename.to_string()
    } else {
        build_nupkg_filename(id_lower, version)
    }
}

/// The 200 for a `.nupkg` the scan gate let through: the buffered bytes,
/// verbatim, so the coding they arrived under is declared (#3149/#3184). The
/// content type is upstream's when it sent one, as on the streaming arm.
fn scanned_nupkg_response(filename: &str, body: proxy_helpers::ScannedProxyBody) -> Response {
    let content_type = body
        .content_type
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, content_type)
        .header(
            "Content-Disposition",
            format!("attachment; filename=\"{}\"", filename),
        )
        .header(CONTENT_LENGTH, body.bytes.len().to_string());
    if let Some(enc) = body.content_encoding {
        builder = builder.header(CONTENT_ENCODING, enc);
    }
    builder.body(Body::from(body.bytes)).unwrap()
}

/// The NuGet half of the generic proxy scan gate.
struct NugetScannedPackage<'a> {
    proxy: &'a crate::services::proxy_service::ProxyService,
    id_lower: &'a str,
    version: &'a str,
}

#[async_trait::async_trait]
impl proxy_helpers::ScannedProxyFile for NugetScannedPackage<'_> {
    const LABEL: &'static str = "nuget package";

    fn synthetic_content_type(_filename: &str) -> String {
        "application/octet-stream".to_string()
    }

    fn identity(
        &self,
        req: &proxy_helpers::ScannedProxyRequest<'_>,
        bytes: &bytes::Bytes,
        digest: &str,
    ) -> proxy_helpers::ProxyScanIdentity {
        let identity = nupkg_identity(req.filename, self.id_lower, self.version, bytes);
        if matches!(identity, proxy_helpers::ProxyScanIdentity::Unestablished) {
            warn!(
                repo_id = %req.repo_id, file = %req.filename, digest = %digest,
                requested = %format!("{}@{}", self.id_lower, self.version),
                "nuget proxy package does not declare the identity it is served as"
            );
        }
        identity
    }

    async fn serve_unscanned_stream(
        &self,
        _state: &SharedState,
        req: &proxy_helpers::ScannedProxyRequest<'_>,
    ) -> Result<Response, Response> {
        // UNRECORDED-PROXY-SERVE: counted by the caller,
        // `proxy_helpers::serve_scanned_proxy_file`, which records this
        // fail-open fallback after it resolves (#4098). Needed because the
        // #3446 gate attributes this call to the impl method around it.
        proxy_helpers::proxy_fetch_streaming_response_with_cache_key(
            self.proxy,
            req.repo_id,
            req.repo_key,
            req.fetch_base,
            req.source_path,
            req.cache_path,
            "application/octet-stream",
            RepositoryFormat::Nuget,
            req.is_head(),
        )
        .await
    }

    fn scanned_response(
        &self,
        req: &proxy_helpers::ScannedProxyRequest<'_>,
        body: proxy_helpers::ScannedProxyBody,
        _pending: bool,
    ) -> Response {
        scanned_nupkg_response(req.filename, body)
    }
}

/// One `.nupkg` (or other flat-container file) a Remote repository, or a
/// Virtual's Remote member, serves: where it is fetched from and cached.
struct NupkgFetch<'a> {
    repo_id: uuid::Uuid,
    repo_key: &'a str,
    upstream_url: &'a str,
    /// Absolute upstream URL (the discovered PackageBaseAddress, or a V2
    /// feed's `package/{id}/{version}`).
    fetch_url: &'a str,
    cache_path: &'a str,
    id_lower: &'a str,
    version: &'a str,
    filename: &'a str,
}

/// Inline scan-and-block for one proxied `.nupkg` (#4102), on the generic
/// gate. Cached under the same key the streaming arm writes, so the buffered
/// and streaming arms share one cache entry and one catalog row. `ctx` is
/// `None` for the row-repair arm, which counts the row's own download.
async fn serve_scanned_nupkg(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    fetch: &NupkgFetch<'_>,
    (action, severity_gate): proxy_helpers::MemberScanPolicy,
    ctx: Option<&crate::api::middleware::download_telemetry::DownloadContext>,
) -> Result<Response, Response> {
    let req = proxy_helpers::ScannedProxyRequest {
        repo_id: fetch.repo_id,
        repo_key: fetch.repo_key,
        fetch_base: fetch.upstream_url,
        format: RepositoryFormat::Nuget,
        source_path: fetch.fetch_url,
        cache_path: fetch.cache_path,
        filename: fetch.filename,
        action,
        severity_gate,
        ctx,
    };
    let file = NugetScannedPackage {
        proxy,
        id_lower: fetch.id_lower,
        version: fetch.version,
    };
    proxy_helpers::serve_scanned_proxy_file(state, proxy, &req, &file).await
}

/// Serve a V2 client's `.nupkg` from a Remote repository's upstream: the
/// legacy `package/{id}/{version}` route (#2775, #4122), through the scan gate
/// when `scan` carries a scan-on-proxy policy (#4102).
///
/// A V3 upstream is fetched from its PackageBaseAddress and shares the V3
/// client's cached body (#4122). Anything else — a V2 upstream, or a probe
/// that errors because a V2 server answers `index.json` with 400, 401, 403 or
/// 5xx — keeps the `package/{id}/{v}` URL and the cache key this route has
/// always written, so a V2-to-V2 remote does not depend on the probe.
///
/// Taking the policy here, not at the call site, means any caller that
/// fetches a V2 package (a Virtual walk over a V2-speaking member included)
/// has to say whether it scans: there is no unscanned V2 fetch to reach by
/// accident.
#[allow(clippy::too_many_arguments)]
async fn proxy_v2_download(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    repo_id: uuid::Uuid,
    repo_key: &str,
    upstream_url: &str,
    (id, version): (&str, &str),
    fallback: ProbeFallback,
    scan: Option<proxy_helpers::MemberScanPolicy>,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let id_lower = id.to_lowercase();
    let filename = build_nupkg_filename(&id_lower, version);
    let started = std::time::Instant::now();
    let (fetch_url, cache_path) =
        match discover_upstream_protocol(proxy, repo_id, repo_key, upstream_url).await {
            // An upstream that did not answer in time is not asked again.
            Err(resp) if !fallback.allows(started.elapsed()) => return Err(resp),
            // No `PackageBaseAddress`: the leaf's `packageContent` names the
            // package, as for a V3 client (#6645).
            Ok(UpstreamProtocol::V3(resources)) if lacks_flat_container(&resources) => {
                let sub_path = flatcontainer_package_sub_path(&id_lower, version, &filename);
                registration_flatcontainer_target(
                    proxy,
                    repo_id,
                    repo_key,
                    upstream_url,
                    &resources,
                    &sub_path,
                )
                .await?
            }
            // `id` and `version` arrive DECODED from the route, so a `?`, `#`
            // or `/` in them would change the upstream request if pasted into
            // the URL as is. Each is encoded as one path segment, the way
            // `flatcontainer_fetch_target` does. The cache keys keep the raw
            // values they have always used, so an ordinary package's key, and
            // the body a V3 client already cached, are unchanged.
            Ok(UpstreamProtocol::V3(resources)) => {
                // The flat container is all-lowercase (#4528).
                let encoded = format!(
                    "{}/{}/{}",
                    urlencoding::encode(&id_lower),
                    urlencoding::encode(&version.to_lowercase()),
                    urlencoding::encode(&filename.to_lowercase())
                );
                let (url, _) = v3_flatcontainer_target(&resources, upstream_url, &encoded)?;
                (
                    url,
                    flatcontainer_cache_path(&flatcontainer_package_sub_path(
                        &id_lower, version, &filename,
                    )),
                )
            }
            Ok(UpstreamProtocol::V2 { .. }) | Err(_) => (
                format!(
                    "{}/package/{}/{}",
                    v2_feed_base(upstream_url),
                    urlencoding::encode(id),
                    urlencoding::encode(version)
                ),
                v2_package_cache_path(&id_lower, version),
            ),
        };
    if let Some(policy) = scan {
        let fetch = NupkgFetch {
            repo_id,
            repo_key,
            upstream_url,
            fetch_url: &fetch_url,
            cache_path: &cache_path,
            id_lower: &id_lower,
            version,
            filename: &filename,
        };
        return serve_scanned_nupkg(state, proxy, &fetch, policy, Some(ctx)).await;
    }
    let response = proxy_helpers::proxy_fetch_streaming_response_with_cache_key(
        proxy,
        repo_id,
        repo_key,
        upstream_url,
        &fetch_url,
        &cache_path,
        "application/octet-stream",
        RepositoryFormat::Nuget,
        ctx.is_head,
    )
    .await
    .inspect_err(upstream_failure(
        "v2_package",
        repo_key,
        upstream_url,
        &fetch_url,
    ))?;
    // #3446: the legacy V2 / Chocolatey download seam counts too. It caches
    // under its own `v2/package/...` key rather than the V3 flat-container key,
    // so it records against that key — the row a V2-only client's downloads
    // actually accumulate on. For a member, that is the MEMBER's row.
    proxy_helpers::record_proxy_download(state, repo_id, repo_key, &cache_path, ctx).await;
    Ok(response)
}

/// Proxy an upstream V3 flat-container document (version list or `.nupkg`).
/// `sub_path` is the portion after the package-content base, e.g.
/// `{id}/index.json` or `{id}/{version}/{file}`. Version lists carry no URLs so
/// no rewriting is needed. Downloads stream (never buffered) under a stable
/// cache key, unless `scan` carries a scan-on-proxy policy: then a package
/// file goes through the scan gate instead (#4102), buffered, under the same
/// cache key. `scan` is ignored for a version list.
#[allow(clippy::too_many_arguments)]
async fn proxy_v3_flatcontainer(
    state: &SharedState,
    proxy: &crate::services::proxy_service::ProxyService,
    fetch_repo_id: uuid::Uuid,
    fetch_repo_key: &str,
    upstream_url: &str,
    sub_path: &str,
    streaming: bool,
    ctx: Option<&crate::api::middleware::download_telemetry::DownloadContext>,
    scan: Option<proxy_helpers::MemberScanPolicy>,
) -> Result<Response, Response> {
    // A version list of an upstream with registrations but no flat container is
    // built from the registrations (#6645).
    if let Some(id_lower) = sub_path.strip_suffix("/index.json").filter(|_| !streaming) {
        if let Some(versions) =
            registration_only_versions(proxy, fetch_repo_id, fetch_repo_key, upstream_url, id_lower)
                .await?
        {
            return Ok(json_versions_response(&versions));
        }
    }
    let (fetch_url, cache_path) =
        flatcontainer_fetch_target(proxy, fetch_repo_id, fetch_repo_key, upstream_url, sub_path)
            .await?;
    // #4365 item 1: the scan decision and the cache key come from one helper.
    let key = nuget_proxy_serve_key(&cache_path);
    let cache_path = key.cache_key;
    let (id_lower, version, filename) =
        split_flatcontainer_sub_path(sub_path).unwrap_or(("", "", sub_path));
    if let Some(policy) = scan.filter(|_| streaming && key.scannable) {
        let fetch = NupkgFetch {
            repo_id: fetch_repo_id,
            repo_key: fetch_repo_key,
            upstream_url,
            fetch_url: &fetch_url,
            cache_path: &cache_path,
            id_lower,
            version,
            filename,
        };
        return serve_scanned_nupkg(state, proxy, &fetch, policy, ctx).await;
    }
    if streaming {
        let response = proxy_helpers::proxy_fetch_streaming_response_with_cache_key(
            proxy,
            fetch_repo_id,
            fetch_repo_key,
            upstream_url,
            &fetch_url,
            &cache_path,
            "application/octet-stream",
            RepositoryFormat::Nuget,
            ctx.is_some_and(|c| c.is_head),
        )
        .await
        .inspect_err(upstream_failure(
            "flatcontainer_package",
            fetch_repo_key,
            upstream_url,
            &fetch_url,
        ))?;
        // #3446: `streaming` is exactly the `.nupkg` arm — the non-streaming
        // sibling below serves a version LIST, which is metadata and must not
        // count. `ctx` is therefore `Some` only where a real download context
        // exists; the repair path (#2929) re-fetches a package on the server's
        // behalf rather than serving a client, and passes `None`.
        //
        // Recorded against `fetch_repo_id`/`fetch_repo_key`, which for a
        // virtual parent is the resolving MEMBER — the repository that owns
        // the proxy cache entry and the catalog row the count is read from.
        if let Some(ctx) = ctx {
            proxy_helpers::record_proxy_download(
                state,
                fetch_repo_id,
                fetch_repo_key,
                &cache_path,
                ctx,
            )
            .await;
        }
        Ok(response)
    } else {
        // Unlike the registration / search / OData arms, this one serves the
        // upstream body VERBATIM (a version list carries no URLs, so nothing is
        // rewritten). That makes it the one NuGet caller that has to forward the
        // upstream coding, hence the `_encoded` variant — surfaced by the #3184
        // widening of `fetch_artifact_with_cache_path_capped`.
        let proxy_helpers::CachedBody {
            content,
            content_type,
            content_encoding,
            stale_since,
            ..
        } = proxy_helpers::proxy_fetch_capped_with_cache_key_encoded(
            proxy,
            fetch_repo_id,
            fetch_repo_key,
            upstream_url,
            &fetch_url,
            &cache_path,
            proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
        )
        .await
        .inspect_err(upstream_failure(
            "flatcontainer_versions",
            fetch_repo_key,
            upstream_url,
            &fetch_url,
        ))?;
        let mut builder = Response::builder().status(StatusCode::OK).header(
            CONTENT_TYPE,
            content_type.unwrap_or_else(|| "application/json".to_string()),
        );
        if let Some(enc) = content_encoding.as_deref() {
            builder = builder.header(CONTENT_ENCODING, enc);
        }
        let builder = proxy_helpers::apply_stale_markers(builder, stale_since);
        Ok(builder.body(Body::from(content)).unwrap())
    }
}

// ---------------------------------------------------------------------------
// GET /nuget/{repo_key}/v3/index.json — Service index
// ---------------------------------------------------------------------------

async fn service_index(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
    base_url: RequestBaseUrl,
) -> Result<Response, Response> {
    let _repo = resolve_nuget_repo(&state.db, &repo_key).await?;

    // Determine the base URL from reverse-proxy / Host headers.
    let base = build_nuget_base_url(base_url.as_str(), &repo_key);

    let index = serde_json::json!({
        "version": "3.0.0",
        "resources": [
            {
                "@id": format!("{}/v3/search", base),
                "@type": "SearchQueryService",
                "comment": "Search packages"
            },
            {
                "@id": format!("{}/v3/search", base),
                "@type": "SearchQueryService/3.0.0-beta",
                "comment": "Search packages"
            },
            {
                "@id": format!("{}/v3/search", base),
                "@type": "SearchQueryService/3.0.0-rc",
                "comment": "Search packages"
            },
            {
                "@id": format!("{}/v3/autocomplete", base),
                "@type": "SearchAutocompleteService",
                "comment": "Package autocomplete"
            },
            {
                "@id": format!("{}/v3/autocomplete", base),
                "@type": "SearchAutocompleteService/3.0.0-beta",
                "comment": "Package autocomplete"
            },
            {
                "@id": format!("{}/v3/autocomplete", base),
                "@type": "SearchAutocompleteService/3.0.0-rc",
                "comment": "Package autocomplete"
            },
            {
                "@id": format!("{}/v3/registration/", base),
                "@type": "RegistrationsBaseUrl",
                "comment": "Package registrations"
            },
            {
                "@id": format!("{}/v3/registration/", base),
                "@type": "RegistrationsBaseUrl/3.0.0-beta",
                "comment": "Package registrations"
            },
            {
                "@id": format!("{}/v3/registration/", base),
                "@type": "RegistrationsBaseUrl/3.0.0-rc",
                "comment": "Package registrations"
            },
            {
                "@id": format!("{}/v3/registration/", base),
                "@type": "RegistrationsBaseUrl/3.6.0",
                "comment": "Package registrations"
            },
            {
                "@id": format!("{}/v3/flatcontainer/", base),
                "@type": "PackageBaseAddress/3.0.0",
                "comment": "Package content"
            },
            {
                "@id": format!("{}/api/v2/package", base),
                "@type": "PackagePublish/2.0.0",
                "comment": "Push packages"
            }
        ]
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string_pretty(&index).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /nuget/{repo_key}/v3/search — Search packages
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize, Default)]
struct SearchQuery {
    q: Option<String>,
    skip: Option<i64>,
    take: Option<i64>,
    #[serde(rename = "prerelease")]
    prerelease: Option<bool>,
}

#[derive(sqlx::FromRow)]
struct SearchPackageRow {
    name: String,
    versions: Vec<String>,
    description: Option<String>,
}

/// The display casing of each of `names` across `repo_ids`, keyed by
/// lowercased id, read from the package catalog (#3835).
///
/// `artifacts.name` holds the lowercased id every lookup compares against
/// (NuGet ids are case-insensitive); the id as authored lives in the one
/// `packages` row per package, which a push names once, with the spelling the
/// first push declared, and reuses thereafter (#3976 / #3978). Reading the
/// display id from that row, rather than from per-version push metadata, keeps
/// it stable when versions are deleted or re-pushed and makes V3 search,
/// registration, autocomplete and the V2 feed report the same id.
///
/// Deterministic when several rows qualify (a virtual repository's members,
/// or the lowercased twin a pre-#3978 push wrote beside the authored row): a
/// row whose name carries casing beats an all-lowercase one, then the oldest
/// row, then the lowest id. On a virtual repository the rows come only from
/// the members `repo_ids` already narrowed to the caller (#3323), so the
/// casing can differ between callers who can see different members.
///
/// Best-effort: an id with no catalog row, or a failed query, is absent and
/// the caller reports the stored (lowercased) name.
async fn catalog_display_ids(
    db: &PgPool,
    repo_ids: &[uuid::Uuid],
    names: &[String],
) -> std::collections::HashMap<String, String> {
    let mut lowered: Vec<String> = names.iter().map(|n| n.to_lowercase()).collect();
    lowered.sort_unstable();
    lowered.dedup();
    if lowered.is_empty() || repo_ids.is_empty() {
        return std::collections::HashMap::new();
    }
    let rows: Vec<(String, String)> = sqlx::query_as(
        r#"
        SELECT DISTINCT ON (LOWER(p.name)) LOWER(p.name), p.name
          FROM packages p
         WHERE p.repository_id = ANY($1::uuid[])
           AND LOWER(p.name) = ANY($2::text[])
         ORDER BY LOWER(p.name), (p.name = LOWER(p.name)), p.created_at, p.id
        "#,
    )
    .bind(repo_ids)
    .bind(&lowered)
    .fetch_all(db)
    .await
    .unwrap_or_else(|e| {
        warn!(error = %e, "NuGet catalog id lookup failed; reporting stored ids");
        Vec::new()
    });
    rows.into_iter().collect()
}

/// `name` in its authored casing from `authored`, else unchanged.
fn authored_or_stored(authored: &std::collections::HashMap<String, String>, name: &str) -> String {
    authored
        .get(&name.to_lowercase())
        .cloned()
        .unwrap_or_else(|| name.to_string())
}

async fn search_packages(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    Query(params): Query<SearchQuery>,
    base_url: RequestBaseUrl,
) -> Result<Response, Response> {
    let repo = resolve_nuget_repo(&state.db, &repo_key).await?;

    let query_term = params.q.unwrap_or_default();
    let skip = params.skip.unwrap_or(0);
    let take = params.take.unwrap_or(20).min(100);
    let prerelease = params.prerelease.unwrap_or(false);

    // Determine base URL for building resource links.
    let base = build_nuget_base_url(base_url.as_str(), &repo_key);

    // Search distinct package names matching the query term.
    let search_pattern = build_nuget_search_pattern(&query_term);

    // Federate over virtual members (local/staging) when the repo is virtual;
    // otherwise query the repo itself.
    let (repo_ids, members) = effective_local_repo_ids(&state.db, auth.as_ref(), &repo).await?;

    let refused = held_rows(&repo)
        .left_out(&state.db, &repo_ids, None)
        .await
        .map_err(IntoResponse::into_response)?;

    // Pull the latest-by-created_at description per package via a LATERAL
    // join so the search payload carries the package summary instead of a
    // hardcoded empty string.
    let packages: Vec<SearchPackageRow> = sqlx::query_as(
        r#"
        SELECT a.name AS name,
               ARRAY_AGG(DISTINCT a.version) FILTER (WHERE a.version IS NOT NULL) AS versions,
               (
                   SELECT am.metadata->>'description'
                   FROM artifacts a2
                   LEFT JOIN artifact_metadata am ON am.artifact_id = a2.id
                   WHERE a2.repository_id = ANY($1::uuid[])
                     AND a2.is_deleted = false
                     AND a2.id <> ALL($5)
                     AND LOWER(a2.name) = LOWER(a.name)
                   ORDER BY a2.created_at DESC
                   LIMIT 1
               ) AS description
        FROM artifacts a
        WHERE a.repository_id = ANY($1::uuid[])
          AND a.is_deleted = false
          AND a.version IS NOT NULL
          AND a.id <> ALL($5)
          AND LOWER(a.name) LIKE $2 ESCAPE '\'
        GROUP BY LOWER(a.name), a.name
        ORDER BY LOWER(a.name)
        LIMIT $3 OFFSET $4
        "#,
    )
    .bind(&repo_ids)
    .bind(&search_pattern)
    .bind(take)
    .bind(skip)
    .bind(&refused)
    .fetch_all(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // Get total count for pagination.
    let total_count: i64 = sqlx::query_scalar(
        r#"
        SELECT COUNT(DISTINCT LOWER(name))::bigint
        FROM artifacts
        WHERE repository_id = ANY($1::uuid[])
          AND is_deleted = false
          AND version IS NOT NULL
          AND id <> ALL($3)
          AND LOWER(name) LIKE $2 ESCAPE '\'
        "#,
    )
    .bind(&repo_ids)
    .bind(&search_pattern)
    .bind(&refused)
    .fetch_one(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    let names: Vec<String> = packages.iter().map(|p| p.name.clone()).collect();
    let authored = catalog_display_ids(&state.db, &repo_ids, &names).await;
    let mut data: Vec<serde_json::Value> = packages
        .iter()
        .map(|p| {
            // URLs carry the lowercased id; `id` the authored one (#3835).
            let id = p.name.to_lowercase();
            let display_id = authored_or_stored(&authored, &p.name);
            // When prerelease=false, prefer the highest *stable* version and
            // only fall back to a pre-release if no stable version exists.
            let latest = select_latest_version(&p.versions, prerelease);

            // Keep every known version in the search result. Virtual
            // repositories merge this list with versions from remote members;
            // the root `version` remains the latest version selected below.
            let versions = p
                .versions
                .iter()
                .map(|version| {
                    serde_json::json!({
                        "version": version,
                        "@id": format!("{}/v3/registration/{}/{}.json", base, id, version),
                    })
                })
                .collect::<Vec<_>>();

            serde_json::json!({
                "@id": format!("{}/v3/registration/{}/index.json", base, id),
                "@type": "Package",
                "registration": format!("{}/v3/registration/{}/index.json", base, id),
                "id": display_id,
                "version": latest,
                "description": p.description.clone().unwrap_or_default(),
                "totalDownloads": 0,
                "versions": versions
            })
        })
        .collect();

    let mut total_hits = total_count;

    // Remote repo: proxy the search to the upstream feed (#3130). The service
    // index advertises SearchQueryService, so answering purely from local
    // `artifacts` rows returned an empty result for an uncached remote. Any
    // failure (no advertised SearchQueryService, a non-http(s) base, fetch
    // error, non-JSON payload) degrades to the local result rather than
    // 5xx-ing — a hard error here breaks the client's package-manager UI
    // entirely.
    if repo.repo_type == RepositoryType::Remote {
        if let (Some(ref upstream_url), Some(ref proxy)) =
            (&repo.upstream_url, &state.proxy_service)
        {
            match proxy_v3_search(
                proxy,
                repo.id,
                &repo_key,
                upstream_url,
                &query_term,
                skip,
                take,
                prerelease,
                base_url.as_str(),
                &repo_key,
            )
            .await
            {
                Ok(upstream) => {
                    return Ok(Response::builder()
                        .status(StatusCode::OK)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(serde_json::to_string(&upstream).unwrap()))
                        .unwrap());
                }
                Err(resp) => {
                    warn!(
                        repo_key = %repo_key,
                        status = %resp.status(),
                        "upstream NuGet search failed; falling back to local results"
                    );
                }
            }
        }
    }

    // Virtual repo: merge each remote member's upstream results into the local
    // ones, deduped case-insensitively by package id. The first source to list
    // an id keeps its entry and its copy of any version listed twice; versions
    // only a later member has are added, and the root `version` is recomputed
    // over the union (#4976). `totalHits` takes the max of the local and
    // upstream totals: the true merged total is unknowable without enumerating
    // both corpora, and max never double-counts a package present on both
    // sides.
    if repo.repo_type == RepositoryType::Virtual {
        if let Some(proxy) = &state.proxy_service {
            for member in &members {
                if member.repo_type != RepositoryType::Remote {
                    continue;
                }
                let Some(upstream_url) = member.upstream_url.as_deref() else {
                    continue;
                };
                match proxy_v3_search(
                    proxy,
                    member.id,
                    &member.key,
                    upstream_url,
                    &query_term,
                    skip,
                    take,
                    prerelease,
                    base_url.as_str(),
                    &repo_key,
                )
                .await
                {
                    Ok(upstream) => {
                        let upstream_total = upstream
                            .get("totalHits")
                            .and_then(|v| v.as_i64())
                            .unwrap_or(0);
                        total_hits = total_hits.max(upstream_total);
                        merge_upstream_search_data_with_prerelease(
                            &mut data,
                            &upstream,
                            take as usize,
                            prerelease,
                        );
                    }
                    Err(resp) => {
                        warn!(
                            repo_key = %repo_key,
                            member_key = %member.key,
                            status = %resp.status(),
                            "upstream NuGet search failed for virtual member; skipping"
                        );
                    }
                }
            }
        }
    }

    let response = serde_json::json!({
        "totalHits": total_hits,
        "data": data
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&response).unwrap()))
        .unwrap())
}

// ---------------------------------------------------------------------------
// GET /nuget/{repo_key}/v3/autocomplete — Package/version autocomplete
// ---------------------------------------------------------------------------

async fn autocomplete_packages(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    Query(params): Query<AutocompleteQuery>,
) -> Result<Response, Response> {
    let repo = resolve_nuget_repo(&state.db, &repo_key).await?;
    let (local_repo_ids, members) =
        effective_local_repo_ids(&state.db, auth.as_ref(), &repo).await?;
    // A version listing (`id=`) is not paged; a package-id listing is.
    let limit = match params.id {
        Some(_) => usize::MAX,
        None => params.paging().1 as usize,
    };

    if repo.repo_type == RepositoryType::Remote {
        if let (Some(upstream_url), Some(proxy)) =
            (repo.upstream_url.as_deref(), state.proxy_service.as_ref())
        {
            let Some(upstream) =
                proxy_v3_autocomplete(proxy, repo.id, &repo_key, upstream_url, &params).await?
            else {
                return Ok(autocomplete_response(0, Vec::new()));
            };
            let mut data = autocomplete_strings(&upstream);
            data.truncate(limit);
            let total_hits = upstream
                .get("totalHits")
                .and_then(serde_json::Value::as_i64)
                .unwrap_or(data.len() as i64);
            return Ok(autocomplete_response(total_hits, data));
        }
    }

    let (mut data, mut total_hits) =
        local_autocomplete_data(&state.db, &local_repo_ids, &params, held_rows(&repo)).await?;

    // A virtual repository merges each remote member's answer into the local
    // one, deduped case-insensitively with local entries winning. As in
    // search, `totalHits` is the max of the totals: the merged total is
    // unknowable without enumerating both sides, and max never double-counts.
    if repo.repo_type == RepositoryType::Virtual {
        if let Some(proxy) = &state.proxy_service {
            for member in &members {
                if member.repo_type != RepositoryType::Remote {
                    continue;
                }
                let Some(upstream_url) = member.upstream_url.as_deref() else {
                    continue;
                };
                match proxy_v3_autocomplete(proxy, member.id, &member.key, upstream_url, &params)
                    .await
                {
                    Ok(Some(upstream)) => {
                        let upstream_total = upstream
                            .get("totalHits")
                            .and_then(serde_json::Value::as_i64)
                            .unwrap_or(0);
                        total_hits = total_hits.max(upstream_total);
                        merge_autocomplete_data(&mut data, autocomplete_strings(&upstream), limit);
                    }
                    Ok(None) => {}
                    Err(resp) => warn!(
                        repo_key = %repo_key,
                        member_key = %member.key,
                        status = %resp.status(),
                        "upstream NuGet autocomplete failed for virtual member; skipping"
                    ),
                }
            }
        }
        if params.id.is_some() {
            data.sort_by(|left, right| version_compare(left, right).cmp(&0));
            total_hits = data.len() as i64;
        }
    }

    Ok(autocomplete_response(total_hits, data))
}

/// Rows of one package a single backfill task reads, newest first (#6647).
const DEPENDENCY_BACKFILL_MAX_ROWS: i64 = 500;

/// Dependency backfills running at once, process-wide. A registration read
/// that finds the limiter full skips the backfill; the next read retries.
static DEPENDENCY_BACKFILL_LIMITER: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(2)));

const DEPENDENCY_BACKFILL_SPOOL_PREFIX: &str = "nuget-deps-";

/// Why a stored package's dependencies could not be read.
enum DependencyReadError {
    /// The row or its object can never yield them: recorded as none.
    Permanent(String),
    /// Worth another try on a later read.
    Transient(String),
}

/// Record the dependencies of this package's rows stored before #6647 in the
/// background, off the request: the registration serves what is stored now.
/// Like `ProxyService::spawn_lazy_catalog_backfill`, skipped when the limiter
/// is saturated.
fn spawn_dependency_backfill(
    state: &SharedState,
    locations: Vec<(uuid::Uuid, StorageLocation)>,
    package_id_lower: &str,
) {
    let Ok(permit) = std::sync::Arc::clone(&DEPENDENCY_BACKFILL_LIMITER).try_acquire_owned() else {
        tracing::debug!(
            package = %package_id_lower,
            "skipping NuGet dependency backfill: limiter saturated"
        );
        return;
    };
    let state = state.clone();
    let package_id_lower = package_id_lower.to_string();
    tokio::spawn(async move {
        let _permit = permit;
        backfill_dependency_groups(&state, &locations, &package_id_lower).await;
    });
}

/// Read and record the dependency groups of every live row of
/// `package_id_lower` in `locations` whose metadata has no `dependencyGroups`.
/// A row that can never be read is recorded with none, so it neither blocks
/// the older rows nor is read again.
async fn backfill_dependency_groups(
    state: &SharedState,
    locations: &[(uuid::Uuid, StorageLocation)],
    package_id_lower: &str,
) {
    let repo_ids: Vec<uuid::Uuid> = locations.iter().map(|(id, _)| *id).collect();
    let rows: Vec<(uuid::Uuid, uuid::Uuid, String, Option<String>, i64)> = match sqlx::query_as(
        "SELECT a.id, a.repository_id, a.storage_key, a.checksum_sha256, a.size_bytes \
         FROM artifacts a LEFT JOIN artifact_metadata am ON am.artifact_id = a.id \
         WHERE a.repository_id = ANY($1) AND a.is_deleted = false AND LOWER(a.name) = $2 \
           AND (am.metadata IS NULL OR NOT (am.metadata ? 'dependencyGroups')) \
         ORDER BY a.created_at DESC LIMIT $3",
    )
    .bind(&repo_ids)
    .bind(package_id_lower)
    .bind(DEPENDENCY_BACKFILL_MAX_ROWS)
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            warn!(package = %package_id_lower, error = %e, "NuGet dependency backfill lookup failed");
            return;
        }
    };
    for (id, repository_id, storage_key, checksum, size) in rows {
        let Some(location) = locations
            .iter()
            .find(|(repo_id, _)| *repo_id == repository_id)
            .map(|(_, location)| location)
        else {
            continue;
        };
        let groups = match read_stored_dependency_groups(
            state,
            location,
            &storage_key,
            checksum.as_deref(),
            size,
        )
        .await
        {
            Ok(groups) => groups,
            Err(DependencyReadError::Permanent(reason)) => {
                warn!(artifact_id = %id, reason = %reason, "NuGet dependency backfill recorded no dependencies for an unreadable package");
                Vec::new()
            }
            Err(DependencyReadError::Transient(reason)) => {
                warn!(artifact_id = %id, reason = %reason, "NuGet dependency backfill skipped a package for now");
                continue;
            }
        };
        let stored = sqlx::query(
            "INSERT INTO artifact_metadata (artifact_id, format, metadata) \
             SELECT a.id, 'nuget', jsonb_build_object('dependencyGroups', $2::jsonb) \
             FROM artifacts a WHERE a.id = $1 AND a.is_deleted = false \
             ON CONFLICT (artifact_id) DO UPDATE \
             SET metadata = artifact_metadata.metadata || EXCLUDED.metadata \
             WHERE NOT (artifact_metadata.metadata ? 'dependencyGroups')",
        )
        .bind(id)
        .bind(serde_json::json!(groups))
        .execute(&state.db)
        .await;
        if let Err(e) = stored {
            warn!(artifact_id = %id, error = %e, "NuGet dependency backfill write failed");
        }
    }
}

/// The dependency groups of one stored `.nupkg`, spooled to the staging
/// directory (one chunk in memory) and verified against the row first.
async fn read_stored_dependency_groups(
    state: &SharedState,
    location: &StorageLocation,
    storage_key: &str,
    checksum_sha256: Option<&str>,
    size_bytes: i64,
) -> Result<Vec<NuspecDependencyGroup>, DependencyReadError> {
    use DependencyReadError::{Permanent, Transient};

    let expected = checksum_sha256
        .and_then(crate::storage::verify::parse_sha256_hex)
        .ok_or_else(|| Permanent("row has no sha256".to_string()))?;
    let storage = state
        .storage_for_repo(location)
        .map_err(|e| Transient(e.to_string()))?;
    let stream = match storage.get_stream(storage_key).await {
        Ok(stream) => stream,
        Err(crate::error::AppError::NotFound(e)) => return Err(Permanent(e)),
        Err(e) => return Err(Transient(e.to_string())),
    };
    let spool_dir = crate::api::handlers::incus::staging_root(&state.config.storage_path);
    tokio::fs::create_dir_all(&spool_dir)
        .await
        .map_err(|e| Transient(format!("spool directory: {e}")))?;
    let spool = tempfile::Builder::new()
        .prefix(DEPENDENCY_BACKFILL_SPOOL_PREFIX)
        .tempfile_in(&spool_dir)
        .map_err(|e| Transient(format!("spool file: {e}")))?;
    let (intact, _) = crate::storage::verify::spool_and_verify(
        stream,
        &spool,
        &expected,
        u64::try_from(size_bytes).ok(),
    )
    .await
    .map_err(|e| Transient(e.to_string()))?;
    if !intact {
        return Err(Permanent(
            "stored object does not match its row".to_string(),
        ));
    }
    let path = spool.path().to_path_buf();
    let parsed = tokio::task::spawn_blocking(move || {
        let file = std::fs::File::open(&path).map_err(|e| e.to_string())?;
        parse_nuspec_from_reader(file)
    })
    .await
    .map_err(|e| Transient(e.to_string()))?;
    drop(spool);
    parsed.map(|info| info.dependency_groups).map_err(Permanent)
}

// ---------------------------------------------------------------------------
// GET /nuget/{repo_key}/v3/registration/{id}/index.json — Registration index
// ---------------------------------------------------------------------------

async fn registration_index(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, package_id)): Path<(String, String)>,
    base_url: RequestBaseUrl,
) -> Result<Response, Response> {
    let repo = resolve_nuget_repo(&state.db, &repo_key).await?;
    let package_id_lower = normalize_registration_package_id(&package_id)?;

    let base = build_nuget_base_url(base_url.as_str(), &repo_key);

    // Resolve the set of local repo IDs to query: the repo itself, or all
    // local/staging members for a virtual repo.
    let (repo_ids, members) = effective_local_repo_ids(&state.db, auth.as_ref(), &repo).await?;

    // Fetch all versions of this package across the effective repo IDs.
    let artifacts = sqlx::query!(
        r#"
        SELECT a.id, a.version as "version?", a.path, a.size_bytes,
               am.metadata as "metadata?"
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = ANY($1::uuid[])
          AND a.is_deleted = false
          AND LOWER(a.name) = $2
        ORDER BY a.created_at ASC
        "#,
        &repo_ids,
        package_id_lower
    )
    .fetch_all(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // Remote repo: proxy the upstream registration index. NuGet V3 does not
    // expose registrations at a fixed path, so the `RegistrationsBaseUrl` is
    // discovered from the service index and the document's embedded URLs are
    // rewritten back to this proxy (#2775).
    if artifacts.is_empty() && repo.repo_type == RepositoryType::Remote {
        if let (Some(ref upstream_url), Some(ref proxy)) =
            (&repo.upstream_url, &state.proxy_service)
        {
            return proxy_v3_registration(
                proxy,
                repo.id,
                &repo_key,
                upstream_url,
                &package_id_lower,
                base_url.as_str(),
                &repo_key,
            )
            .await;
        }
    }

    let refused = held_rows(&repo)
        .left_out(&state.db, &repo_ids, Some(&package_id_lower))
        .await
        .map_err(IntoResponse::into_response)?;
    let artifacts: Vec<_> = artifacts
        .into_iter()
        .filter(|a| !refused.contains(&a.id))
        .collect();

    // A virtual repository merges its remote members' registrations with its
    // hosted members' rows, rather than serving whichever half answered first:
    // a package id published by one hosted member used to hide every upstream
    // version of it, and NuGet resolves a version through this document (#3980).
    let mut upstream_docs = Vec::new();
    if repo.repo_type == RepositoryType::Virtual {
        if let Some(proxy) = &state.proxy_service {
            for member in members
                .iter()
                .filter(|member| member.repo_type == RepositoryType::Remote)
            {
                let Some(upstream_url) = member.upstream_url.as_deref() else {
                    continue;
                };
                let Ok((document, _)) = fetch_v3_registration(
                    proxy,
                    member.id,
                    &member.key,
                    upstream_url,
                    &package_id_lower,
                    base_url.as_str(),
                    &repo_key,
                )
                .await
                else {
                    continue;
                };
                if let Ok(document) = serde_json::from_str::<serde_json::Value>(&document) {
                    upstream_docs.push(document);
                }
            }
        }
    }

    if artifacts.is_empty() && upstream_docs.is_empty() {
        return Err((StatusCode::NOT_FOUND, "Package not found").into_response());
    }

    // The catalog's spelling, as search and the V2 feed report it (#3835).
    let display_id = authored_or_stored(
        &catalog_display_ids(
            &state.db,
            &repo_ids,
            std::slice::from_ref(&package_id_lower),
        )
        .await,
        &package_id_lower,
    );

    // #6647: rows stored before dependencies were recorded get them in the
    // background, read from their `.nupkg`.
    if artifacts
        .iter()
        .any(|a| stored_dependency_groups(a.metadata.as_ref()).is_none())
    {
        let locations: Vec<(uuid::Uuid, StorageLocation)> =
            if repo.repo_type == RepositoryType::Virtual {
                members
                    .iter()
                    .filter(|m| m.repo_type != RepositoryType::Remote)
                    .map(|m| (m.id, m.storage_location()))
                    .collect()
            } else {
                vec![(repo.id, repo.storage_location())]
            };
        spawn_dependency_backfill(&state, locations, &package_id_lower);
    }

    let items: Vec<serde_json::Value> = artifacts
        .iter()
        .map(|a| {
            let version = a.version.as_deref().unwrap_or("0.0.0");
            let description = a
                .metadata
                .as_ref()
                .and_then(|m| m.get("description"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let authors = a
                .metadata
                .as_ref()
                .and_then(|m| m.get("authors"))
                .and_then(|v| v.as_str())
                .unwrap_or("");

            // The registration leaf `@id` must dereference to a route the
            // server actually serves. There is no per-version leaf route
            // (`/v3/registration/{id}/{version}.json` 404s); the only served
            // registration route is the index. Point the leaf (and its
            // catalogEntry) at that index with a `#{version}` fragment — the
            // fragment identifies the inlined item and is stripped by the
            // client before the GET, so it resolves to `registration_index`
            // (200). This mirrors the page `@id` below (`index.json#page/0`).
            let entry_id = format!(
                "{}/v3/registration/{}/index.json#{}",
                base, package_id_lower, version
            );
            let mut leaf = serde_json::json!({
                "@id": entry_id,
                "catalogEntry": {
                    "@id": entry_id,
                    "id": display_id,
                    "version": version,
                    "description": description,
                    "authors": authors,
                    "packageContent": format!(
                        "{}/v3/flatcontainer/{}/{}/{}.{}.nupkg",
                        base, package_id_lower, version, package_id_lower, version
                    ),
                    "listed": true,
                },
                "packageContent": format!(
                    "{}/v3/flatcontainer/{}/{}/{}.{}.nupkg",
                    base, package_id_lower, version, package_id_lower, version
                ),
            });
            let groups = stored_dependency_groups(a.metadata.as_ref()).unwrap_or_default();
            if !groups.is_empty() {
                leaf["catalogEntry"]["dependencyGroups"] =
                    serde_json::json!(registration_dependency_groups(&groups, &entry_id, &base));
            }
            leaf
        })
        .collect();

    let (items, passthrough_pages) = merge_registration_leaves(items, &upstream_docs);
    let leaf_version = |leaf: &serde_json::Value| {
        leaf.pointer("/catalogEntry/version")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("0.0.0")
            .to_string()
    };
    let lower_version = items.first().map(leaf_version).unwrap_or_default();
    let upper_version = items.last().map(leaf_version).unwrap_or_default();

    let mut pages = Vec::with_capacity(1 + passthrough_pages.len());
    if !items.is_empty() {
        pages.push(serde_json::json!({
            "@id": format!("{}/v3/registration/{}/index.json#page/0", base, package_id_lower),
            "count": items.len(),
            "lower": lower_version,
            "upper": upper_version,
            "items": items,
        }));
    }
    pages.extend(passthrough_pages);

    let response = serde_json::json!({
        "@id": format!("{}/v3/registration/{}/index.json", base, package_id_lower),
        "count": pages.len(),
        "items": pages,
    });

    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&response).unwrap()))
        .unwrap())
}

async fn registration_subresource(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, package_id, subpath)): Path<(String, String, String)>,
    base_url: RequestBaseUrl,
) -> Result<Response, Response> {
    let subpath_segments = parse_registration_subpath(&subpath)?;
    let repo = resolve_nuget_repo(&state.db, &repo_key).await?;
    let (_, members) = effective_local_repo_ids(&state.db, auth.as_ref(), &repo).await?;
    let package_id_lower = normalize_registration_package_id(&package_id)?;

    if repo.repo_type == RepositoryType::Remote {
        if let (Some(upstream_url), Some(proxy)) =
            (repo.upstream_url.as_deref(), state.proxy_service.as_ref())
        {
            return proxy_v3_registration_subresource(
                proxy,
                repo.id,
                &repo_key,
                upstream_url,
                &package_id_lower,
                &subpath_segments,
                base_url.as_str(),
                &repo_key,
            )
            .await;
        }
    }

    if repo.repo_type == RepositoryType::Virtual {
        if let Some(proxy) = &state.proxy_service {
            for member in &members {
                if member.repo_type != RepositoryType::Remote {
                    continue;
                }
                let Some(upstream_url) = member.upstream_url.as_deref() else {
                    continue;
                };
                match proxy_v3_registration_subresource(
                    proxy,
                    member.id,
                    &member.key,
                    upstream_url,
                    &package_id_lower,
                    &subpath_segments,
                    base_url.as_str(),
                    &repo_key,
                )
                .await
                {
                    Ok(response) => return Ok(response),
                    Err(response) => warn!(
                        repo_key = %repo_key,
                        member_key = %member.key,
                        status = %response.status(),
                        "upstream NuGet registration page failed for virtual member; skipping"
                    ),
                }
            }
        }
    }

    Err((
        StatusCode::NOT_FOUND,
        "NuGet registration resource not found",
    )
        .into_response())
}

// ---------------------------------------------------------------------------
// GET /nuget/{repo_key}/v3/flatcontainer/{id}/index.json — Version list
// ---------------------------------------------------------------------------

/// Append the `incoming` versions not already listed, compared
/// case-insensitively (`1.0.0-Beta` and `1.0.0-beta` are one NuGet version),
/// the versions already present winning.
fn merge_versions_case_insensitive(
    versions: &mut Vec<String>,
    incoming: impl IntoIterator<Item = String>,
) {
    let mut seen: std::collections::HashSet<String> =
        versions.iter().map(|v| v.to_ascii_lowercase()).collect();
    for version in incoming {
        if seen.insert(version.to_ascii_lowercase()) {
            versions.push(version);
        }
    }
}

async fn flatcontainer_versions(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, package_id)): Path<(String, String)>,
) -> Result<Response, Response> {
    let repo = resolve_nuget_repo(&state.db, &repo_key).await?;
    // #4102: the id is joined into the upstream version-list URL.
    reject_ambiguous_proxied_coordinate(&repo, &[&package_id])?;
    let package_id_lower = package_id.to_lowercase();

    // Resolve the set of local repo IDs to query: the repo itself, or all
    // local/staging members for a virtual repo.
    let (repo_ids, members) = effective_local_repo_ids(&state.db, auth.as_ref(), &repo).await?;

    let refused = held_rows(&repo)
        .left_out(&state.db, &repo_ids, Some(&package_id_lower))
        .await
        .map_err(IntoResponse::into_response)?;
    let mut versions: Vec<String> = sqlx::query_scalar(
        r#"
        SELECT DISTINCT version
        FROM artifacts
        WHERE repository_id = ANY($1::uuid[])
          AND is_deleted = false
          AND id <> ALL($3)
          AND LOWER(name) = $2
          AND version IS NOT NULL
        "#,
    )
    .bind(&repo_ids)
    .bind(&package_id_lower)
    .bind(&refused)
    .fetch_all(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // A virtual repository federates the version list: a package id that one
    // hosted member publishes must not hide the versions a remote member has,
    // or restoring any other version of it fails (#3980).
    if repo.repo_type == RepositoryType::Virtual {
        if let Some(proxy) = &state.proxy_service {
            for member in members
                .iter()
                .filter(|member| member.repo_type == RepositoryType::Remote)
            {
                let Some(remote) = remote_member_versions(proxy, member, &package_id_lower).await
                else {
                    continue;
                };
                merge_versions_case_insensitive(&mut versions, remote);
            }
        }
    }

    // A remote repository's rows are only the versions a client has already
    // downloaded through it, so answering from them alone hid every other
    // upstream version — `dotnet list package --outdated` and the IDE version
    // pickers saw nothing newer than the cache (#3870). Merge the upstream
    // list in, whichever protocol it speaks; an upstream failure degrades to
    // the cached versions rather than failing a list that has an answer.
    if repo.repo_type == RepositoryType::Remote && !versions.is_empty() {
        if let (Some(upstream_url), Some(proxy)) =
            (repo.upstream_url.as_deref(), state.proxy_service.as_ref())
        {
            match remote_upstream_versions(
                proxy,
                repo.id,
                &repo_key,
                upstream_url,
                &package_id_lower,
            )
            .await
            {
                Ok(Some(upstream)) => merge_versions_case_insensitive(&mut versions, upstream),
                Ok(None) => {}
                Err(resp) => warn!(
                    repo_key = %repo_key,
                    status = %resp.status(),
                    "upstream NuGet version list failed; returning cached versions"
                ),
            }
        }
    }

    versions.sort_by(|a, b| match version_compare(a, b) {
        n if n < 0 => std::cmp::Ordering::Less,
        n if n > 0 => std::cmp::Ordering::Greater,
        _ => std::cmp::Ordering::Equal,
    });

    if versions.is_empty() {
        // Cache miss: proxy the flat-container version index from upstream via
        // the discovered `PackageBaseAddress` (#2775). The version list carries
        // no URLs, so it is served through verbatim.
        let sub_path = format!("{}/index.json", package_id_lower);

        // Remote repo: fetch directly from its upstream.
        if repo.repo_type == RepositoryType::Remote {
            if let (Some(ref upstream_url), Some(ref proxy)) =
                (&repo.upstream_url, &state.proxy_service)
            {
                // A V2 upstream has no flat container; its version list is
                // synthesized from `FindPackagesById()` (#4122).
                if let UpstreamProtocol::V2 { base } =
                    discover_upstream_protocol(proxy, repo.id, &repo_key, upstream_url).await?
                {
                    let mut versions = v2_upstream_versions(
                        proxy,
                        repo.id,
                        &repo_key,
                        upstream_url,
                        &base,
                        &package_id_lower,
                    )
                    .await?;
                    if versions.is_empty() {
                        return Err((StatusCode::NOT_FOUND, "Package not found").into_response());
                    }
                    versions.sort_by(|a, b| version_compare(a, b).cmp(&0));
                    return Ok(json_versions_response(&versions));
                }
                // Version LIST: metadata, never a download (#3446), and never
                // scanned (#4102).
                return proxy_v3_flatcontainer(
                    &state,
                    proxy,
                    repo.id,
                    &repo_key,
                    upstream_url,
                    &sub_path,
                    false,
                    None,
                    None,
                )
                .await;
            }
        }

        // A virtual repository has already asked every remote member above.
        return Err((StatusCode::NOT_FOUND, "Package not found").into_response());
    }

    Ok(json_versions_response(&versions))
}

/// The flat-container version-list response.
fn json_versions_response(versions: &[String]) -> Response {
    let body = build_flatcontainer_versions_json(versions);
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_string(&body).unwrap()))
        .unwrap()
}

// ---------------------------------------------------------------------------
// GET /nuget/{repo_key}/v3/flatcontainer/{id}/{version}/{filename} — Download
// ---------------------------------------------------------------------------

/// Which protocol surface a virtual download answers (#4126 follow-up). The
/// two treat a failed V3 probe on a REMOTE member differently, exactly as they
/// do for a standalone remote.
#[derive(Clone, Copy)]
enum DownloadSurface<'a> {
    /// The V3 flat container. A probe error skips the member: a transient
    /// failure of a real V3 feed must not be answered from V2 paths.
    V3,
    /// The legacy V2 `package/` route. A probe error keeps the member's V2
    /// path, so a V2 server that answers `index.json` with 400, 401, 403 or 5xx
    /// still serves. Carries the id as the client sent it.
    V2 { id: &'a str },
}

/// Serve one package coordinate from a virtual repository's members.
///
/// One walk in CONFIGURED priority order (#3980). Hosted members used to
/// resolve LAST — every remote member was asked first, so a coordinate a
/// hosted member holds was served from upstream instead, or 404'd when
/// upstream did not have it. Resolving hosted members first would only mirror
/// that inversion, so members are walked in the order the virtual repository
/// declares them, in runs of one kind: a run of hosted members goes through
/// the shared priority-preserving resolver, and a remote member is asked
/// through the NuGet-specific proxy leg, which that resolver's
/// path-concatenating leg cannot do (#2775).
///
/// Shared by the V3 flat-container route and the legacy V2 `package/` route
/// (#4021), so both honour the same member priority, the same
/// caller-authorized member set, and the same terminal-policy rule. They
/// differ only in how a REMOTE member is fetched; see [`DownloadSurface`].
///
/// #4102: when any Remote member scans on proxy (the stricter of the
/// virtual's and the member's policy), the walk runs through
/// [`proxy_helpers::walk_virtual_members_with_scan`], the walk Maven and sbt
/// use: each run of members that do not scan is resolved exactly as before
/// ([`walk_unscanned_nuget_members`]), and each scanning member serves through
/// the scan gate, whose 403/409/423 ends the walk while any other failure
/// moves to the next member. With scanning off everywhere nothing changes.
#[allow(clippy::too_many_arguments)]
async fn virtual_member_download(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo_id: uuid::Uuid,
    package_id_lower: &str,
    version: &str,
    filename: &str,
    surface: DownloadSurface<'_>,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    // Caller-authorized member walk (#3323): a private member's upstream —
    // reached with that member's stored credentials — must not be proxied for
    // a caller who cannot read it.
    let members = proxy_helpers::authorized_virtual_members(&state.db, auth, repo_id).await?;
    if members.is_empty() {
        return Err(proxy_helpers::no_accessible_members_response());
    }
    // GHSA-hm87-38mh-69vr: both routes read the Virtual's own curation only;
    // each Remote member's rules decide whether it serves.
    let members = proxy_helpers::curation_allowed_members(
        &state.db,
        members,
        package_id_lower,
        Some(version),
    )
    .await
    .map_err(|block| block.into_rest_response())?;
    let db = state.db.clone();
    let sub_path = flatcontainer_package_sub_path(package_id_lower, version, filename);
    let upstream_path = flatcontainer_cache_path(&sub_path);
    let local_fetch = |member_id: uuid::Uuid, location: StorageLocation| {
        let db = db.clone();
        let state = state.clone();
        let vname = package_id_lower.to_string();
        let vversion = version.to_string();
        async move {
            proxy_helpers::local_fetch_by_lookup(
                &db,
                &state,
                member_id,
                &location,
                proxy_helpers::LocalLookup::NameVersionCaseInsensitive(&vname, &vversion),
            )
            .await
        }
    };
    let walk = NugetMemberWalk {
        state,
        sub_path: &sub_path,
        upstream_path: &upstream_path,
        filename,
        version,
        surface,
        ctx,
    };
    let unscanned_run = |run: Vec<crate::models::repository::Repository>, fallback| {
        walk_unscanned_nuget_members(&walk, run, fallback, &local_fetch)
    };

    if let Some(proxy) = state.proxy_service.as_deref() {
        let walk = &walk;
        let scanned = |member: crate::models::repository::Repository,
                       policy: proxy_helpers::MemberScanPolicy| async move {
            walk.remote_download(proxy, &member, Some(policy)).await
        };
        if let Some(served) = proxy_helpers::walk_virtual_members_with_scan(
            &state.db,
            repo_id,
            members.clone(),
            unscanned_run,
            scanned,
        )
        .await
        {
            return served;
        }
    }

    // #5810: no member scans; the virtual's member-fallback policy.
    let fallback = proxy_helpers::virtual_member_fallback(&state.db, repo_id).await;
    unscanned_run(members, fallback)
        .await
        .unwrap_or_else(|| Err(proxy_helpers::member_miss_response()))
}

/// What one Virtual download walk asks every member for.
struct NugetMemberWalk<'a> {
    state: &'a SharedState,
    /// `{id}/{version}/{file}` below a Remote member's PackageBaseAddress.
    sub_path: &'a str,
    /// `v3/flatcontainer/{id}/{version}/{file}`, the hosted resolver's path.
    upstream_path: &'a str,
    filename: &'a str,
    version: &'a str,
    surface: DownloadSurface<'a>,
    ctx: &'a crate::api::middleware::download_telemetry::DownloadContext,
}

impl NugetMemberWalk<'_> {
    async fn remote_download(
        &self,
        proxy: &crate::services::proxy_service::ProxyService,
        member: &crate::models::repository::Repository,
        scan: Option<proxy_helpers::MemberScanPolicy>,
    ) -> Result<Response, Response> {
        let upstream_url = member.upstream_url.as_deref().unwrap_or_default();
        // Both legs are boxed: this walk is the deepest future that reaches
        // the proxy fetch, and inlining the fetch's state machine here took
        // the walk's layout past the compiler's query-depth limit once the
        // upstream gate grew (#5282, #5286).
        match self.surface {
            DownloadSurface::V3 => {
                Box::pin(proxy_v3_flatcontainer(
                    self.state,
                    proxy,
                    member.id,
                    &member.key,
                    upstream_url,
                    self.sub_path,
                    true,
                    Some(self.ctx),
                    scan,
                ))
                .await
            }
            DownloadSurface::V2 { id } => {
                Box::pin(proxy_v2_download(
                    self.state,
                    proxy,
                    member.id,
                    &member.key,
                    upstream_url,
                    (id, self.version),
                    ProbeFallback::IfAnsweredQuickly,
                    scan,
                    self.ctx,
                ))
                .await
            }
        }
    }
}

/// Walk a run of members that do not scan on proxy, in order (#3980): a run
/// of hosted members goes through the shared priority-preserving resolver,
/// and a Remote member is asked through the NuGet-specific proxy leg, which
/// that resolver's path-concatenating leg cannot do (#2775). `None` when no
/// member serves, so a scan-aware walk moves on to its next member.
///
/// A member that could not answer (#5504, #5574) is passed over so a later
/// member in the run can still serve; only when none does is the run reported
/// as the walk's 503. Strict fallback (#5810) ends the run at once instead.
async fn walk_unscanned_nuget_members<F, Fut>(
    walk: &NugetMemberWalk<'_>,
    members: Vec<crate::models::repository::Repository>,
    fallback: proxy_helpers::VirtualMemberFallback,
    local_fetch: &F,
) -> Option<Result<Response, Response>>
where
    F: Fn(uuid::Uuid, StorageLocation) -> Fut,
    Fut: std::future::Future<
        Output = Result<crate::services::proxy_service::StreamingFetchResult, Response>,
    >,
{
    let state = walk.state;
    let mut unavailable = false;
    let mut idx = 0;
    while idx < members.len() {
        if members[idx].repo_type == RepositoryType::Remote {
            let member = &members[idx];
            idx += 1;
            let (Some(proxy), Some(_)) = (
                state.proxy_service.as_deref(),
                member.upstream_url.as_deref(),
            ) else {
                continue;
            };
            match walk.remote_download(proxy, member, None).await {
                Ok(resp) => return Some(Ok(resp)),
                // #5810: in strict mode a member that could not answer ends
                // the walk instead of letting a lower member serve.
                Err(resp)
                    if fallback.is_strict()
                        && proxy_helpers::is_member_unavailable_response(&resp) =>
                {
                    return Some(Err(proxy_helpers::member_unavailable_response()));
                }
                // #5504: a non-strict run remembers an unavailable member
                // and moves on, so a later member can still serve.
                Err(resp) if proxy_helpers::is_member_unavailable_response(&resp) => {
                    unavailable = true;
                }
                // Any other failure, an upstream 403/409 included, is a miss
                // on this Remote, as before #5574.
                Err(_) => {}
            }
            continue;
        }
        let run_start = idx;
        while idx < members.len() && members[idx].repo_type != RepositoryType::Remote {
            idx += 1;
        }
        // No proxy service is passed: every member in this run is hosted, so
        // the resolver never reaches its proxy leg.
        match proxy_helpers::resolve_virtual_download_from_members(
            members[run_start..idx].to_vec(),
            fallback,
            None,
            walk.upstream_path,
            None,
            local_fetch,
        )
        .await
        {
            Ok(result) => {
                return Some(proxy_helpers::stream_fetch_result(
                    result,
                    "application/octet-stream",
                    Some(walk.filename),
                ))
            }
            // A member refusing what it HOLDS is terminal (#3220): falling
            // through would serve the blocked package from a later member or
            // upstream instead.
            Err(resp) if proxy_helpers::is_member_policy_block_response(&resp) => {
                return Some(Err(resp))
            }
            // A hosted member's storage fault (#5574): remembered, and a
            // later member in the run may still serve. Strict mode ends here.
            Err(resp) if proxy_helpers::is_member_unavailable_response(&resp) => {
                if fallback.is_strict() {
                    return Some(Err(resp));
                }
                unavailable = true;
            }
            Err(_) => {}
        }
    }
    unavailable.then(|| Err(proxy_helpers::member_unavailable_response()))
}

async fn flatcontainer_download(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, package_id, version, filename)): Path<(String, String, String, String)>,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_nuget_repo(&state.db, &repo_key).await?;
    // #4102: a coordinate the upstream could read as a different file than
    // the one classified and cached is refused before anything else.
    reject_ambiguous_proxied_coordinate(&repo, &[&package_id, &version, &filename])?;
    let package_id_lower = package_id.to_lowercase();

    // Curation enforcement (#2930): block a curated package before it is
    // resolved locally or proxied from an upstream V3 feed. No-op for hosted
    // repos / curation off.
    proxy_helpers::enforce_curation(&state.db, &repo, &package_id_lower, Some(&version)).await?;

    // Find the artifact matching this package/version.
    let artifact = sqlx::query!(
        r#"
        SELECT id, storage_key, size_bytes, checksum_sha256, content_type
        FROM artifacts
        WHERE repository_id = $1
          AND is_deleted = false
          AND LOWER(name) = $2
          AND version = $3
        LIMIT 1
        "#,
        repo.id,
        package_id_lower,
        version
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;
    // #6433: a proxy-cache row is served only after its cache sidecar is
    // checked: one nothing vouches for is no row (a Remote resolves it through
    // its proxy path below), a held or refused one is the gate's answer.
    let artifact = proxy_helpers::vouched_row(&state, repo.id, artifact, |a| {
        proxy_helpers::ServedRowRef::new(&a.storage_key, Some(a.size_bytes))
    })
    .await?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Package version not found").into_response());

    let artifact = match artifact {
        Ok(a) => a,
        Err(not_found) => {
            if repo.repo_type == RepositoryType::Remote {
                if let (Some(ref upstream_url), Some(ref proxy)) =
                    (&repo.upstream_url, &state.proxy_service)
                {
                    // Resolve the upstream `PackageBaseAddress` from the service
                    // index and stream the .nupkg from there (#2775), through
                    // the scan gate when this repository scans on proxy (#4102).
                    let sub_path =
                        flatcontainer_package_sub_path(&package_id_lower, &version, &filename);
                    return proxy_v3_flatcontainer(
                        &state,
                        proxy,
                        repo.id,
                        &repo_key,
                        upstream_url,
                        &sub_path,
                        true,
                        Some(&ctx),
                        proxy_helpers::remote_scan_policy(&state.db, repo.id).await?,
                    )
                    .await;
                }
            }
            // Virtual repo: members in priority order.
            if repo.repo_type == RepositoryType::Virtual {
                return virtual_member_download(
                    &state,
                    auth.as_ref(),
                    repo.id,
                    &package_id_lower,
                    &version,
                    &filename,
                    DownloadSurface::V3,
                    &ctx,
                )
                .await;
            }
            return Err(not_found);
        }
    };

    // Read from storage.
    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    // Check quarantine status before serving
    crate::services::quarantine_service::check_artifact_download(&state.db, artifact.id)
        .await
        .map_err(|e| e.into_response())?;

    // Every repo type streams a present blob straight from storage so a large
    // `.nupkg` never buffers in heap.
    //
    // A Remote repo additionally self-heals the "row exists but the object is
    // gone" state: the `artifacts` row survives (a pre-#1278 proxy-cache row, a
    // hydrated/replicated copy, or a package published into the remote) while the
    // blob has been evicted or lost. That repair used to buffer the re-pull
    // through `proxy_fetch_capped(.., DEFAULT_METADATA_MAX_BYTES)` against
    // `{upstream_url}/v3/flatcontainer/{id}/{version}/{file}`, which was wrong
    // twice over:
    //
    //  1. A `.nupkg` is an artifact, not metadata. The capped fetch does not
    //     truncate — it 502s the moment the body would exceed the 8 MiB metadata
    //     ceiling — so the repair failed outright for every package that is
    //     legitimately larger (`Microsoft.CodeAnalysis.*`, `Microsoft.ML.*`,
    //     `SkiaSharp.NativeAssets.*`, essentially all native-runtime packages).
    //     Same defect class the PyPI wheel recovery path fixed by streaming in
    //     #2192 / #1608 Phase 4c.
    //  2. More fundamentally, the path was concatenated onto `upstream_url`
    //     directly, bypassing the service-index discovery every other V3 call
    //     site performs (#2775). NuGet V3 has no fixed layout: nuget.org serves
    //     package content from `https://api.nuget.org/v3-flatcontainer/`, and a
    //     configured upstream is normally the `.../v3/index.json` document, so the
    //     concatenation produced `.../v3/index.json/v3/flatcontainer/...` — a
    //     guaranteed 404. The repair was broken against a real feed regardless of
    //     body size.
    //
    // The repair resolves `PackageBaseAddress` from the upstream service index
    // and keys the proxy cache on `v3/flatcontainer/{id}/{version}/{file}` — the
    // exact path the old buffered fetch keyed on — so entries cached by the
    // previous code are still hits rather than orphans. Which *transfer* shape it
    // uses depends on whether the row carries a digest we can enforce.
    //
    // #2929 — VERIFY-THEN-SERVE when it does.
    //
    // The repair pulls fresh bytes from upstream and writes them back under THIS
    // row's storage key. `check_artifact_download` a few lines above authorised
    // this download on THIS row, and the row records `checksum_sha256`. So the
    // hash an admin reviewed when releasing this artifact from quarantine is the
    // hash the client must actually receive; if the repair serves something else,
    // the quarantine decision was made about a blob nobody ever delivered and the
    // control is weaker than it reads.
    //
    // Enforcing that requires the whole body in hand BEFORE any of it is written
    // back or forwarded, which is why this arm buffers where the primary
    // cache-miss arm streams. Streaming and aborting mid-body on a mismatch is
    // not an equivalent option: the digest is only known after the last byte has
    // already been forwarded, so the client is left holding a truncated file it
    // may cache or retry into — a failure that is silent at exactly the moment it
    // most needs to be loud. On a mismatch nothing is written back, so the entry
    // stays missing: a transient bad upstream self-heals on the next request and a
    // persistently wrong one keeps erroring instead of poisoning the cache.
    //
    // The refetch still commits to the SHARED proxy cache under
    // `v3/flatcontainer/...` before this gate sees the bytes, exactly as the
    // streaming repair does. That is contained rather than ignored: the artifact
    // row is looked up ABOVE this point, so while the row exists every request
    // for it lands here and is re-gated — a mismatching cached body is refused
    // again rather than served warm (the repair is idempotent in that sense).
    // The proxy-cache entry only becomes directly reachable through the
    // no-row arm, where there is no recorded digest and no row-scoped quarantine
    // decision to honour in the first place. Keeping unverified bytes out of the
    // proxy cache as well needs a buffered-verified fetch primitive that does not
    // exist yet; it is a cache-hygiene improvement, not a hole in this gate.
    //
    // Buffering is bounded by `VERIFIED_NUPKG_REPAIR_MAX_BYTES` (#2928), applied
    // twice: pre-flight against the row's recorded `size_bytes`, and again as the
    // capped fetch's own ceiling in case the row understates what upstream serves.
    // Over-limit is a hard error. It deliberately does NOT fall back to the
    // unverified streaming repair — silently downgrading integrity for big
    // packages would make the guarantee depend on package size, which is the one
    // property an attacker controls.
    //
    // When the row has no enforceable digest (see `normalize_expected_sha256`),
    // there is nothing to verify against and the repair takes exactly the route
    // the primary cache-miss arm takes: `proxy_v3_flatcontainer(.., streaming =
    // true)` streams the body to the client while teeing it into the proxy cache,
    // unbounded and unchanged from #2919. Gating is preserved on that path: the
    // streaming leader re-applies the Package Age Policy hold (#1770/#1771 — a
    // policy-enabled repo refuses to open a new streaming fetch at all) plus the
    // sidecar `quarantine_until` on a proxy-cache hit, and it single-flights the
    // cold-cache open itself (#1631 layer 2 / #1694) so the buffered helper's
    // hydration lease is not lost. Its response carries the proxy's streaming
    // shape rather than this handler's `Content-Length`/`Content-Disposition` —
    // identical to the primary Remote arm, and NuGet clients name the file from
    // the request URL.
    //
    // A blob that IS present is streamed straight from storage as before: this
    // arm only governs the repair, and re-hashing every stored byte on every hit
    // is a different (much more expensive) control than #2929 asks for.
    //
    // `content_length` normally comes from the row, as for any streamed blob. The
    // verified repair overrides it with the length it actually holds: a row whose
    // `size_bytes` has drifted from its (verified-correct) body would otherwise
    // emit a `Content-Length` the body never satisfies, leaving the client
    // hanging or treating a complete file as truncated.
    let mut content_length = artifact.size_bytes;
    let mut scan = None;
    let body: futures::stream::BoxStream<'static, crate::error::Result<bytes::Bytes>> =
        match storage.get_stream(&artifact.storage_key).await {
            Ok(stream) => {
                // #5076: a row a scanning Remote holds goes through the scan
                // gate, graded as the proxied package would be. The bytes are
                // verified against the row there (#4989, #4323). The repair
                // arms below gate (or digest-pin) their own bytes.
                let gate_name = stored_nupkg_gate_name(&filename, &package_id_lower, &version);
                let gated = proxy_helpers::gate_opened_stored_row(
                    &state,
                    storage.as_ref(),
                    &proxy_helpers::StoredRow {
                        repo: &repo,
                        filename: &gate_name,
                        artifact_id: artifact.id,
                        storage_key: &artifact.storage_key,
                        size_bytes: artifact.size_bytes,
                        is_head: ctx.is_head,
                    },
                    StoredNupkg {
                        id_lower: &package_id_lower,
                        version: &version,
                    },
                    stream,
                )
                .await?;
                scan = gated.scan;
                gated.body
            }
            Err(crate::error::AppError::NotFound(missing)) => {
                let remote_proxy = if repo.repo_type == RepositoryType::Remote {
                    match (&repo.upstream_url, &state.proxy_service) {
                        (Some(upstream_url), Some(proxy)) => Some((upstream_url, proxy)),
                        _ => None,
                    }
                } else {
                    None
                };

                let Some((upstream_url, proxy)) = remote_proxy else {
                    return Err(crate::api::handlers::storage_err_plain(&missing));
                };

                let sub_path =
                    flatcontainer_package_sub_path(&package_id_lower, &version, &filename);
                // #4102: the scan-on-proxy policy both repair arms honour.
                let repair_scan = proxy_helpers::remote_scan_policy(&state.db, repo.id).await?;

                match proxy_helpers::normalize_expected_sha256(&artifact.checksum_sha256) {
                    Some(expected) => {
                        tracing::warn!(
                            artifact_id = %artifact.id,
                            storage_key = %artifact.storage_key,
                            "nuget proxy cache entry is missing on disk; re-fetching from the \
                             discovered PackageBaseAddress (buffered, digest-verified)"
                        );

                        if artifact.size_bytes > VERIFIED_NUPKG_REPAIR_MAX_BYTES as i64 {
                            tracing::error!(
                                target: "security",
                                artifact_id = %artifact.id,
                                storage_key = %artifact.storage_key,
                                size_bytes = artifact.size_bytes,
                                limit_bytes = VERIFIED_NUPKG_REPAIR_MAX_BYTES,
                                "refusing to repair a missing .nupkg: verification requires \
                                 buffering the whole body and this row exceeds the ceiling; \
                                 serving it unverified would silently drop the #2929 guarantee"
                            );
                            return Err((
                                StatusCode::INSUFFICIENT_STORAGE,
                                "cached package is missing and is too large to repair under \
                                 checksum verification; restore it from backup or re-publish",
                            )
                                .into_response());
                        }

                        // #4102: the bytes this arm serves are pinned to the
                        // row's digest, so a stored `vulnerable` verdict for
                        // exactly that digest is known before any fetch. A
                        // scanning repository refuses it rather than serve
                        // known-bad bytes (they are not otherwise scanned).
                        if let Some((action, severity_gate)) = repair_scan {
                            use crate::services::proxy_scan_service::SeverityDecision;
                            match proxy_helpers::stored_vulnerable_verdict_decision(
                                &state.db,
                                &expected,
                                severity_gate,
                            )
                            .await
                            {
                                Some(SeverityDecision::Blocks) => {
                                    return Err(proxy_helpers::audited_scan_blocked_response(
                                        &state.db, repo.id, &filename, &expected,
                                    ));
                                }
                                Some(SeverityDecision::Inconclusive) if action.is_fail_closed() => {
                                    return Err(proxy_helpers::scan_pending_locked_response(
                                        &filename,
                                    ));
                                }
                                _ => {}
                            }
                        }

                        let (fetch_url, cache_path) = flatcontainer_fetch_target(
                            proxy,
                            repo.id,
                            &repo_key,
                            upstream_url,
                            &sub_path,
                        )
                        .await?;

                        let content = proxy_helpers::get_cached_or_refetch(
                            &state.db,
                            artifact.id,
                            storage.as_ref(),
                            &artifact.storage_key,
                            Some(expected.as_str()),
                            || async {
                                let (bytes, _content_type) =
                                    proxy_helpers::proxy_fetch_capped_with_cache_key(
                                        proxy,
                                        repo.id,
                                        &repo_key,
                                        upstream_url,
                                        &fetch_url,
                                        &cache_path,
                                        VERIFIED_NUPKG_REPAIR_MAX_BYTES,
                                    )
                                    .await?;
                                Ok(bytes)
                            },
                        )
                        .await?;

                        content_length = content.len() as i64;
                        Box::pin(futures::stream::once(async move { Ok(content) }))
                    }
                    None => {
                        // #2921: the streaming repair below warms only the
                        // SHARED proxy cache; the row's own `storage_key`
                        // stayed dangling forever, so everything that reads
                        // it directly (scanning, quality gates, replication,
                        // promotion, signing, backup/export, the V2 OData
                        // download) kept seeing a missing blob. When a
                        // previous repair has already committed the body to
                        // the proxy cache, copy it back to the row's key and
                        // serve from storage exactly like the primary path —
                        // no upstream traffic. A cold cache (or any copy
                        // failure) falls back to the streaming repair, which
                        // warms the cache so the NEXT request completes the
                        // heal.
                        //
                        // #4102: NOT when the repository scans on proxy. The
                        // cache entry may hold a body the gate refused (the
                        // buffered fetch commits before the verdict, #4365),
                        // and copying it would serve it with no verdict. The
                        // gated refetch below is cache-first anyway, so the
                        // warm body is reused, now through the gate.
                        let cache_path = flatcontainer_cache_path(&sub_path);
                        let rematerialized = match repair_scan {
                            Some(_) => None,
                            None => {
                                rematerialize_row_blob_from_proxy_cache(
                                    proxy,
                                    &repo_key,
                                    &cache_path,
                                    storage.as_ref(),
                                    artifact.id,
                                    &artifact.storage_key,
                                )
                                .await
                            }
                        };
                        let healed = match rematerialized {
                            Some(copied) => storage
                                .get_stream(&artifact.storage_key)
                                .await
                                .ok()
                                .map(|s| (s, copied)),
                            None => None,
                        };
                        if let Some((stream, copied)) = healed {
                            content_length = copied;
                            // Falls through to the shared `record_download`
                            // and storage-streaming response below.
                            stream
                        } else {
                            tracing::warn!(
                                artifact_id = %artifact.id,
                                storage_key = %artifact.storage_key,
                                "nuget proxy cache entry is missing on disk; re-fetching from \
                                 the discovered PackageBaseAddress (streaming, no enforceable \
                                 digest recorded)"
                            );
                            // `None` context: this arm has a REAL `artifacts`
                            // row (it is repairing that row's missing blob), so
                            // it is counted by the hosted `record_download`
                            // just below. Passing a context here would
                            // double-count the same download in both the
                            // hosted and the proxy statistics table (#3446).
                            //
                            // #4102: these are fresh upstream bytes with no
                            // recorded digest to hold them to, so a repository
                            // that scans on proxy gates them like any other
                            // proxied package.
                            let response = proxy_v3_flatcontainer(
                                &state,
                                proxy,
                                repo.id,
                                &repo_key,
                                upstream_url,
                                &sub_path,
                                true,
                                None,
                                repair_scan,
                            )
                            .await?;
                            // Recorded after the upstream body is open so a
                            // failed repair is not counted as a download; the
                            // shared `record_download` below is skipped by
                            // this early return.
                            crate::services::artifact_service::record_download(
                                &state.db,
                                artifact.id,
                                &ctx,
                            )
                            .await;
                            return Ok(response);
                        }
                    }
                }
            }
            Err(e) => {
                return Err(crate::api::handlers::storage_err_plain(&e));
            }
        };

    // Record download.
    crate::services::artifact_service::record_download(&state.db, artifact.id, &ctx).await;

    use futures::StreamExt as _;
    Ok(proxy_helpers::StoredRowBody::stamp(
        scan,
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(
                "Content-Disposition",
                format!("attachment; filename=\"{}\"", filename),
            )
            .header(CONTENT_LENGTH, content_length.to_string())
            .body(Body::from_stream(
                body.map(|r| r.map_err(|e| std::io::Error::other(e.to_string()))),
            ))
            .unwrap(),
    ))
}

// ---------------------------------------------------------------------------
// NuGet / Chocolatey V2 (OData) read protocol (#2775)
// ---------------------------------------------------------------------------
//
// Chocolatey (`choco`) and the classic `nuget` V2 client speak OData, not V3.
// A remote repo proxies its upstream V2 feed and rewrites the absolute URLs it
// embeds (`<content src>`, entry `<id>`, `xml:base`) back to this proxy so the
// client's follow-up downloads come through us. A hosted repo answers the same
// OData shapes from local rows.

/// Build an XML `Response` with the given status/content-type/body.
fn xml_response(status: StatusCode, content_type: &str, body: String) -> Response {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .body(Body::from(body))
        .unwrap()
}

/// Extract a single-quoted OData string argument named `key` from a query or
/// key segment, e.g. `id='Foo'` -> `Foo`. Pure + case-insensitive on the key.
fn odata_string_arg(haystack: &str, key: &str) -> Option<String> {
    let lower = haystack.to_lowercase();
    let needle = format!("{}=", key.to_lowercase());
    let start = lower.find(&needle)? + needle.len();
    let rest = &haystack[start..];
    let rest = rest.trim_start();
    let rest = rest.strip_prefix('\'')?;
    let end = rest.find('\'')?;
    Some(rest[..end].to_string())
}

/// Parse the `(Id='x',Version='y')` key of a `Packages(...)` OData segment.
fn parse_packages_key(segment: &str) -> (Option<String>, Option<String>) {
    (
        odata_string_arg(segment, "Id"),
        odata_string_arg(segment, "Version"),
    )
}

/// Rewrite the upstream feed base to this proxy's V2 base throughout a proxied
/// OData document. String-based so it covers `<id>`, `<content src>` and
/// `xml:base` uniformly regardless of the feed's exact shape. Pure.
fn rewrite_v2_odata(body: &str, upstream_base: &str, ak_v2_base: &str) -> String {
    let up = upstream_base.trim_end_matches('/');
    let ak = ak_v2_base.trim_end_matches('/');
    body.replace(up, ak)
}

/// A `<content src=.../>` .nupkg download link relative to the AK V2 base.
fn v2_content_src(ak_v2_base: &str, id: &str, version: &str) -> String {
    format!(
        "{}/package/{}/{}",
        ak_v2_base.trim_end_matches('/'),
        id,
        version
    )
}

/// GET /nuget/{repo_key}/v2 — OData service document (collection listing).
async fn v2_service_document(
    State(state): State<SharedState>,
    Path(repo_key): Path<String>,
    base_url: RequestBaseUrl,
) -> Result<Response, Response> {
    let _repo = resolve_nuget_repo(&state.db, &repo_key).await?;
    let base = format!("{}/nuget/{}/v2/", base_url.as_str(), repo_key);
    let doc = format!(
        r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<service xml:base="{base}" xmlns="http://www.w3.org/2007/app" xmlns:atom="http://www.w3.org/2005/Atom">
  <workspace>
    <atom:title>Default</atom:title>
    <collection href="Packages">
      <atom:title>Packages</atom:title>
    </collection>
  </workspace>
</service>"#
    );
    Ok(xml_response(
        StatusCode::OK,
        "application/xml;charset=utf-8",
        doc,
    ))
}

/// Minimal static OData `$metadata` (EDMX) advertising the V1FeedPackage entity
/// set. Sufficient for `choco`/`nuget` V2 clients to bind the feed.
const V2_METADATA_EDMX: &str = r#"<?xml version="1.0" encoding="utf-8"?>
<edmx:Edmx Version="1.0" xmlns:edmx="http://schemas.microsoft.com/ado/2007/06/edmx">
  <edmx:DataServices xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata" m:DataServiceVersion="2.0">
    <Schema Namespace="NuGet.Server.DataServices" xmlns="http://schemas.microsoft.com/ado/2006/04/edm">
      <EntityType Name="V2FeedPackage" m:HasStream="true">
        <Key><PropertyRef Name="Id"/><PropertyRef Name="Version"/></Key>
        <Property Name="Id" Type="Edm.String" Nullable="false"/>
        <Property Name="Version" Type="Edm.String" Nullable="false"/>
        <Property Name="Authors" Type="Edm.String"/>
        <Property Name="Description" Type="Edm.String"/>
        <Property Name="PackageHash" Type="Edm.String"/>
        <Property Name="PackageHashAlgorithm" Type="Edm.String"/>
        <Property Name="PackageSize" Type="Edm.Int64"/>
      </EntityType>
      <EntityContainer Name="FeedContext" m:IsDefaultEntityContainer="true">
        <EntitySet Name="Packages" EntityType="NuGet.Server.DataServices.V2FeedPackage"/>
        <FunctionImport Name="FindPackagesById" EntitySet="Packages" ReturnType="Collection(NuGet.Server.DataServices.V2FeedPackage)" m:HttpMethod="GET">
          <Parameter Name="id" Type="Edm.String"/>
        </FunctionImport>
      </EntityContainer>
    </Schema>
  </edmx:DataServices>
</edmx:Edmx>"#;

/// A single hosted-repo OData `<entry>` for a package version.
struct V2Entry {
    id: String,
    version: String,
    authors: String,
    description: String,
    hash_sha256_b64: Option<String>,
    size: i64,
}

fn build_v2_entry(ak_v2_base: &str, e: &V2Entry) -> String {
    let content_src = v2_content_src(ak_v2_base, &e.id, &e.version);
    let entry_id = format!(
        "{}/Packages(Id='{}',Version='{}')",
        ak_v2_base.trim_end_matches('/'),
        e.id,
        e.version
    );
    let hash = e.hash_sha256_b64.clone().unwrap_or_default();
    format!(
        r#"  <entry>
    <id>{entry_id}</id>
    <title type="text">{id}</title>
    <content type="application/zip" src="{content_src}"/>
    <m:properties>
      <d:Id>{id}</d:Id>
      <d:Version>{version}</d:Version>
      <d:Authors>{authors}</d:Authors>
      <d:Description>{description}</d:Description>
      <d:PackageHash>{hash}</d:PackageHash>
      <d:PackageHashAlgorithm>SHA256</d:PackageHashAlgorithm>
      <d:PackageSize m:type="Edm.Int64">{size}</d:PackageSize>
    </m:properties>
  </entry>
"#,
        entry_id = entry_id,
        id = xml_escape(&e.id),
        content_src = content_src,
        version = xml_escape(&e.version),
        authors = xml_escape(&e.authors),
        description = xml_escape(&e.description),
        hash = hash,
        size = e.size,
    )
}

fn build_v2_feed(ak_v2_base: &str, entries: &[V2Entry]) -> String {
    let base = format!("{}/", ak_v2_base.trim_end_matches('/'));
    let body: String = entries
        .iter()
        .map(|e| build_v2_entry(ak_v2_base, e))
        .collect();
    format!(
        r#"<?xml version="1.0" encoding="utf-8" standalone="yes"?>
<feed xml:base="{base}" xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">
  <title type="text">Packages</title>
{body}</feed>"#
    )
}

/// Minimal XML text escape for entity content.
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// GET /nuget/{repo_key}/v2/*odata — OData query, `$metadata`, or download.
/// Whether the path part of `odata` has a `.` or `..` segment, also spelled
/// with `%2e`, which URL parsing resolves.
fn has_dot_segment(odata: &str) -> bool {
    let path = odata.split_once('?').map_or(odata, |(path, _)| path);
    path.split('/').any(|segment| {
        let segment = segment.to_ascii_lowercase().replace("%2e", ".");
        segment == "." || segment == ".."
    })
}

async fn v2_odata(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path((repo_key, odata)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    base_url: RequestBaseUrl,
    ctx: crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    let repo = resolve_nuget_repo(&state.db, &repo_key).await?;
    let ak_v2_base = format!("{}/nuget/{}/v2", base_url.as_str(), repo_key);
    let odata = odata.trim_end_matches('/').to_string();
    // A dot segment would make the upstream resolve a different resource than
    // the cache key names (`FindPackagesById()/../package/<id>/<ver>`).
    if has_dot_segment(&odata) {
        return Err((StatusCode::BAD_REQUEST, "Invalid OData path").into_response());
    }

    // OData $metadata document (static; sufficient for choco/nuget to bind).
    if odata.eq_ignore_ascii_case("$metadata") {
        return Ok(xml_response(
            StatusCode::OK,
            "application/xml;charset=utf-8",
            V2_METADATA_EDMX.to_string(),
        ));
    }

    // Package content download: /v2/package/{id}/{version}.
    if let Some(rest) = odata.strip_prefix("package/") {
        let mut it = rest.splitn(2, '/');
        let id = it.next().unwrap_or_default().to_string();
        let version = it.next().unwrap_or_default().to_string();
        return v2_download(&state, auth.as_ref(), &repo, &repo_key, &id, &version, &ctx).await;
    }

    // Otherwise an OData query: FindPackagesById(), Packages(...), Search(), ...
    // Remote: proxy the upstream feed and rewrite its embedded URLs (#2775).
    if repo.repo_type == RepositoryType::Remote {
        if let (Some(ref upstream_url), Some(ref proxy)) =
            (&repo.upstream_url, &state.proxy_service)
        {
            // A V3 upstream serves no OData at all, so proxying the verb
            // verbatim 404s. Answer the V2 client from the V3 documents
            // instead (#4122). Only a positive V3 answer translates: a probe
            // that errors (a V2 server answering `index.json` with 400, 401,
            // 403 or 5xx) keeps the verbatim pass-through this route has
            // always used, so a working V2-to-V2 remote never starts to
            // depend on a V3 endpoint it does not have.
            if let Ok(UpstreamProtocol::V3(_)) =
                discover_upstream_protocol(proxy, repo.id, &repo_key, upstream_url).await
            {
                let entries = v2_entries_from_v3_upstream(
                    proxy,
                    repo.id,
                    &repo_key,
                    upstream_url,
                    &odata,
                    query.as_deref().unwrap_or(""),
                    base_url.as_str(),
                )
                .await?;
                return Ok(xml_response(
                    StatusCode::OK,
                    "application/atom+xml;charset=utf-8",
                    build_v2_feed(&ak_v2_base, &entries),
                ));
            }
            let up = upstream_url.trim_end_matches('/');
            let fetch_url = match &query {
                Some(q) if !q.is_empty() => format!("{}/{}?{}", up, odata, q),
                _ => format!("{}/{}", up, odata),
            };
            let cache_path = format!(
                "v2/{}",
                bounded_cache_segment(&format!("{}_{}", odata, query.as_deref().unwrap_or("")))
            );
            let (content, content_type) = proxy_helpers::proxy_fetch_capped_with_cache_key(
                proxy,
                repo.id,
                &repo_key,
                upstream_url,
                &fetch_url,
                &cache_path,
                proxy_helpers::DEFAULT_METADATA_MAX_BYTES,
            )
            .await?;
            let body = String::from_utf8_lossy(&content);
            let rewritten = rewrite_v2_odata(&body, up, &ak_v2_base);
            return Ok(xml_response(
                StatusCode::OK,
                &content_type.unwrap_or_else(|| "application/atom+xml;charset=utf-8".to_string()),
                rewritten,
            ));
        }
    }

    // Hosted / local: build the OData feed from local rows.
    let (id_filter, version_filter) = if odata.starts_with("Packages(") {
        parse_packages_key(&odata)
    } else if odata.eq_ignore_ascii_case("FindPackagesById()") {
        (odata_string_arg(query.as_deref().unwrap_or(""), "id"), None)
    } else {
        // Search() and bare Packages: list everything (bounded).
        (None, None)
    };

    let mut entries = load_hosted_v2_entries(
        &state,
        auth.as_ref(),
        &repo,
        id_filter.as_deref(),
        version_filter.as_deref(),
    )
    .await?;

    // A virtual repository also answers from its remote members (#4021).
    // Previously the member list was resolved and discarded, so a Chocolatey
    // or nuget.exe client saw hosted members only — whichever protocol the
    // remote members speak.
    if repo.repo_type == RepositoryType::Virtual {
        if let Some(proxy) = &state.proxy_service {
            let (_ids, members) = effective_local_repo_ids(&state.db, auth.as_ref(), &repo).await?;
            for member in members
                .iter()
                .filter(|member| member.repo_type == RepositoryType::Remote)
            {
                let Some(upstream_url) = member.upstream_url.as_deref() else {
                    continue;
                };
                match remote_member_v2_entries(
                    proxy,
                    member,
                    upstream_url,
                    &odata,
                    query.as_deref().unwrap_or(""),
                    base_url.as_str(),
                )
                .await
                {
                    Ok(member_entries) => merge_v2_entries(&mut entries, member_entries),
                    // One unreachable member must not empty the whole feed.
                    Err(resp) => warn!(
                        repo_key = %repo_key,
                        member_key = %member.key,
                        status = %resp.status(),
                        "NuGet V2 feed: skipping virtual member"
                    ),
                }
            }
        }
    }

    let feed = build_v2_feed(&ak_v2_base, &entries);
    Ok(xml_response(
        StatusCode::OK,
        "application/atom+xml;charset=utf-8",
        feed,
    ))
}

/// Replace characters that would break a proxy-cache storage path.
fn sanitize_cache_segment(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Byte ceiling for a single proxy-cache path segment (#3291).
///
/// Filesystem storage backends cap each path *component* at 255 bytes (Linux
/// `NAME_MAX`; ext4/xfs/NTFS likewise). `ProxyService::check_cache_key_length`
/// bounds the whole key at the 1024-byte object-store limit but says nothing
/// about individual components, so a large Chocolatey/NuGet V2 OData query
/// sanitized into one segment made every sidecar write fail with `File name
/// too long (os error 36)` — the entry was then treated as a permanent cache
/// miss and every search/list re-queried upstream. 200 leaves headroom below
/// 255 for per-backend path decoration.
const MAX_CACHE_SEGMENT_BYTES: usize = 200;

/// Number of hex chars of the disambiguating SHA-256 kept in a bounded
/// segment (128 bits — comfortably collision-free for cache keying).
const CACHE_SEGMENT_HASH_CHARS: usize = 32;

/// Sanitize `raw` into a single proxy-cache path segment with a bounded
/// length.
///
/// Segments at or under [`MAX_CACHE_SEGMENT_BYTES`] keep the exact historical
/// [`sanitize_cache_segment`] output, so existing cache entries stay hits. A
/// longer segment is truncated and suffixed with a SHA-256 prefix of the
/// *raw* input, so distinct queries that share a long prefix — or that
/// sanitize to identical bytes — still map to distinct, stable cache entries.
fn bounded_cache_segment(raw: &str) -> String {
    let sanitized = sanitize_cache_segment(raw);
    if sanitized.len() <= MAX_CACHE_SEGMENT_BYTES {
        return sanitized;
    }
    let digest = hex::encode(Sha256::digest(raw.as_bytes()));
    // `sanitize_cache_segment` output is pure ASCII, so byte slicing cannot
    // split a code point.
    let keep = MAX_CACHE_SEGMENT_BYTES - 1 - CACHE_SEGMENT_HASH_CHARS;
    format!(
        "{}-{}",
        &sanitized[..keep],
        &digest[..CACHE_SEGMENT_HASH_CHARS]
    )
}

/// One hosted row of a V2 feed ([`load_hosted_v2_entries`]).
#[derive(sqlx::FromRow)]
struct HostedV2Row {
    name: String,
    version: Option<String>,
    size_bytes: i64,
    checksum_sha256: Option<String>,
    metadata: Option<serde_json::Value>,
}

/// Load hosted V2 feed entries for a repo, optionally filtered by package
/// id/version. Federates over virtual local members like the V3 handlers.
async fn load_hosted_v2_entries(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    id_filter: Option<&str>,
    version_filter: Option<&str>,
) -> Result<Vec<V2Entry>, Response> {
    let (repo_ids, _members) = effective_local_repo_ids(&state.db, auth, repo).await?;
    let id_lower = id_filter.map(|s| s.to_lowercase());
    let refused = held_rows(repo)
        .left_out(&state.db, &repo_ids, id_filter)
        .await
        .map_err(IntoResponse::into_response)?;
    let rows: Vec<HostedV2Row> = sqlx::query_as(
        r#"
        SELECT a.name, a.version, a.size_bytes, a.checksum_sha256, am.metadata
        FROM artifacts a
        LEFT JOIN artifact_metadata am ON am.artifact_id = a.id
        WHERE a.repository_id = ANY($1::uuid[])
          AND a.is_deleted = false
          AND a.version IS NOT NULL
          AND ($2::text IS NULL OR LOWER(a.name) = $2)
          AND ($3::text IS NULL OR a.version = $3)
          AND a.id <> ALL($4)
        ORDER BY a.name ASC, a.created_at ASC
        LIMIT 500
        "#,
    )
    .bind(&repo_ids)
    .bind(id_lower.as_deref())
    .bind(version_filter)
    .bind(&refused)
    .fetch_all(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // Every version reports the one authored id, the first push's spelling,
    // as V3 does -- not whichever spelling that version was pushed under.
    let names: Vec<String> = rows.iter().map(|r| r.name.clone()).collect();
    let authored = catalog_display_ids(&state.db, &repo_ids, &names).await;
    Ok(rows
        .into_iter()
        .map(|r| {
            let meta = r.metadata;
            let authors = meta
                .as_ref()
                .and_then(|m| m.get("authors"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let description = meta
                .as_ref()
                .and_then(|m| m.get("description"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let hash_sha256_b64 = r
                .checksum_sha256
                .as_ref()
                .and_then(|hex| hex::decode(hex).ok().map(|bytes| base64_standard(&bytes)));
            V2Entry {
                id: authored_or_stored(&authored, &r.name),
                version: r.version.unwrap_or_default(),
                authors,
                description,
                hash_sha256_b64,
                size: r.size_bytes,
            }
        })
        .collect())
}

/// GET /nuget/{repo_key}/v2/package/{id}/{version} — download the .nupkg.
/// Remote repos stream from their upstream V2 feed; hosted repos serve from
/// storage.
///
/// `auth` is the CALLER (#3324): on a Virtual repo the member walk is
/// narrowed to the members the caller may read, matching the V3
/// `flatcontainer_download` sibling. Without it the legacy V2 / Chocolatey
/// route streamed a PRIVATE member's `.nupkg` to an anonymous caller through
/// a public virtual parent.
async fn v2_download(
    state: &SharedState,
    auth: Option<&AuthExtension>,
    repo: &RepoInfo,
    repo_key: &str,
    id: &str,
    version: &str,
    ctx: &crate::api::middleware::download_telemetry::DownloadContext,
) -> Result<Response, Response> {
    // Curation enforcement (#2930): gate the V2 .nupkg download seam too, so a
    // block rule holds regardless of whether the client uses the V3 flat
    // container or the legacy V2 package route. No-op for hosted / curation off.
    proxy_helpers::enforce_curation(&state.db, repo, &id.to_lowercase(), Some(version)).await?;
    // #4102: the id and version are joined into the upstream package URL.
    reject_ambiguous_proxied_coordinate(repo, &[id, version])?;

    if repo.repo_type == RepositoryType::Remote {
        if let (Some(ref upstream_url), Some(ref proxy)) =
            (&repo.upstream_url, &state.proxy_service)
        {
            // #4102: through the scan gate when this repository scans on proxy.
            return proxy_v2_download(
                state,
                proxy,
                repo.id,
                repo_key,
                upstream_url,
                (id, version),
                ProbeFallback::Always,
                proxy_helpers::remote_scan_policy(&state.db, repo.id).await?,
                ctx,
            )
            .await;
        }
        return Err((StatusCode::NOT_FOUND, "Package not found").into_response());
    }

    // Hosted / local: look the artifact up and stream from storage. The id
    // set is caller-authorized: a virtual member this caller may not read is
    // dropped, so its bytes read as "not found" here (#3324).
    let id_lower = id.to_lowercase();
    let locations = effective_local_repo_locations_for_caller(&state.db, repo, auth).await?;
    let repo_ids: Vec<uuid::Uuid> = locations.iter().map(|(id, _)| *id).collect();
    let artifact = sqlx::query!(
        r#"
        SELECT id, repository_id, storage_key, size_bytes, checksum_sha256
        FROM artifacts
        WHERE repository_id = ANY($1::uuid[])
          AND is_deleted = false
          AND LOWER(name) = $2
          AND version = $3
        LIMIT 1
        "#,
        &repo_ids,
        id_lower,
        version,
    )
    .fetch_optional(&state.db)
    .await
    .map_err(crate::api::handlers::db_err)?;

    // A virtual repository falls through to its members, exactly as the V3
    // flat-container route does: without this a V2 client could only ever
    // download from a hosted member (#4021).
    let Some(artifact) = artifact else {
        if repo.repo_type == RepositoryType::Virtual {
            return virtual_member_download(
                state,
                auth,
                repo.id,
                &id_lower,
                version,
                &build_nupkg_filename(&id_lower, version),
                DownloadSurface::V2 { id },
                ctx,
            )
            .await;
        }
        return Err((StatusCode::NOT_FOUND, "Package version not found").into_response());
    };

    // Serve the bytes from the WINNING row's own repository location (#3329):
    // a virtual member's `storage_key` is rooted at the member's backend +
    // path, so resolving it against the parent's location points at a
    // non-existent object (a guaranteed 500 on the filesystem backend). The
    // `find` cannot legitimately miss — the query is constrained to exactly
    // these ids — so the fallback is a defensive server error, not a route.
    let location = locations
        .iter()
        .find(|(repo_id, _)| *repo_id == artifact.repository_id)
        .map(|(_, loc)| loc.clone())
        .ok_or_else(|| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Storage location unresolved for artifact repository",
            )
                .into_response()
        })?;
    let storage = state
        .storage_for_repo(&location)
        .map_err(|e| e.into_response())?;
    crate::services::quarantine_service::check_artifact_download(&state.db, artifact.id)
        .await
        .map_err(|e| e.into_response())?;
    let filename = build_nupkg_filename(&id_lower, version);
    let stream = storage
        .get_stream(&artifact.storage_key)
        .await
        .map_err(|e| crate::api::handlers::storage_err_plain(&e))?;
    // #5076: a row of a scanning Remote (one with no upstream to proxy, the
    // only Remote that reaches this lookup) goes through the scan gate. A
    // Virtual's ids are its hosted members, which are never gated. The bytes
    // are verified against the row there (#4989, #4323).
    let proxy_helpers::StoredRowBody { body: stream, scan } =
        proxy_helpers::gate_opened_stored_row(
            state,
            storage.as_ref(),
            &proxy_helpers::StoredRow {
                repo,
                filename: &filename,
                artifact_id: artifact.id,
                storage_key: &artifact.storage_key,
                size_bytes: artifact.size_bytes,
                is_head: ctx.is_head,
            },
            StoredNupkg {
                id_lower: &id_lower,
                version,
            },
            stream,
        )
        .await?;
    crate::services::artifact_service::record_download(&state.db, artifact.id, ctx).await;
    use futures::StreamExt as _;
    Ok(proxy_helpers::StoredRowBody::stamp(
        scan,
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(
                "Content-Disposition",
                format!("attachment; filename=\"{}\"", filename),
            )
            .header(CONTENT_LENGTH, artifact.size_bytes.to_string())
            .body(Body::from_stream(
                stream.map(|r| r.map_err(|e| std::io::Error::other(e.to_string()))),
            ))
            .unwrap(),
    ))
}

/// Standard base64 encode (used for the OData `PackageHash`).
fn base64_standard(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The `packages.name` an earlier push of this id already registered (#3976).
///
/// A NuGet id is case-insensitive, so `FiscalTapeParser.Xml` and
/// `fiscaltapeparser.xml` are the same package, but `packages` is
/// `UNIQUE (repository_id, name)` over the raw text. Reusing the stored casing
/// keeps a later push that spells the id differently on the row the first push
/// created instead of opening a twin beside it.
///
/// Chosen by the same rule the reads report the id with
/// ([`catalog_display_ids`]), so the row a push extends is the row whose
/// spelling clients see, including where a pre-#3978 push left a lowercased
/// twin beside the authored row.
///
/// Best-effort like the catalog writes it feeds: a failed lookup falls back to
/// the `.nuspec` casing rather than failing the push.
pub(crate) async fn existing_catalog_name(
    db: &PgPool,
    repository_id: uuid::Uuid,
    lowercased_id: &str,
) -> Option<String> {
    catalog_display_ids(db, &[repository_id], &[lowercased_id.to_string()])
        .await
        .remove(lowercased_id)
}

// ---------------------------------------------------------------------------
// PUT /nuget/{repo_key}/api/v2/package — Push package
// ---------------------------------------------------------------------------

async fn push_package(
    State(state): State<SharedState>,
    Extension(auth): Extension<Option<AuthExtension>>,
    Path(repo_key): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, Response> {
    // `repo_visibility_middleware` resolves the caller for every format route
    // — including the `X-NuGet-ApiKey` push credential (#2642) — and rejects an
    // unauthenticated or invalid-credential write with 401 before this handler
    // runs, so the auth extension is always present here.
    //
    // Require it rather than re-authenticating locally: a second credential
    // path in the handler would be strictly weaker than the middleware's,
    // because it can only reach `require_scope_response` with `None`, which is
    // a no-op — silently skipping the GHSA-vvc3-h39c-mrq5 write-scope check.
    let auth = auth.ok_or_else(|| {
        Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .body(Body::from("Authentication required"))
            .unwrap()
    })?;
    // GHSA-vvc3-h39c-mrq5: enforce write scope before doing anything else.
    crate::api::middleware::auth::require_scope_response(Some(&auth), "write:artifacts")?;
    let user_id = auth.user_id;
    let repo = resolve_nuget_repo(&state.db, &repo_key).await?;
    proxy_helpers::reject_write_if_not_hosted(&repo.repo_type)?;
    repo.reject_if_promotion_only(false)?;

    // Ingest the body as a stream — dotnet sends multipart/form-data, other
    // clients (curl, older tooling) send the raw .nupkg. Both spool to a bounded
    // scratch file while computing SHA-256/SHA-1/MD5 incrementally, never
    // buffering the whole package in memory.
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let (staged, digests) = if content_type.contains("multipart/form-data") {
        // Streaming-multipart branch: parse the envelope off the body stream
        // (no full-body buffer) and stage the first file part on the
        // repository's backend when it streams natively (#4990).
        let boundary = multer::parse_boundary(content_type)
            .map_err(|_| (StatusCode::BAD_REQUEST, "Missing multipart boundary").into_response())?;
        let mut multipart = multer::Multipart::new(body.into_data_stream(), boundary);
        let field = multipart
            .next_field()
            .await
            .map_err(|e| {
                (
                    StatusCode::BAD_REQUEST,
                    format!("Invalid multipart body: {e}"),
                )
                    .into_response()
            })?
            .ok_or_else(|| (StatusCode::BAD_REQUEST, "Invalid multipart body").into_response())?;
        super::repositories::GenericStagedBody::stage_for_repo(&state, &repo, field).await?
    } else {
        // Raw-binary branch: the entire body is the .nupkg.
        super::repositories::GenericStagedBody::stage_for_repo(
            &state,
            &repo,
            body.into_data_stream(),
        )
        .await?
    };

    if staged.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Empty package body").into_response());
    }

    // Parse .nuspec from the staged body (the ZIP reader needs Read + Seek);
    // run the blocking archive read off the async runtime. A backend-staged
    // body is materialized to a temporary local file just for the parse
    // (#4990). #2561: permit held across the blocking decode, fast-fail 503 on
    // saturation.
    let nuspec = {
        let local =
            super::repositories::materialize_staged_for_repo(&state, &repo, &staged).await?;
        let staged_path = local.path().to_path_buf();
        crate::util::bounded_archive::with_ingest_extraction_async(|| {
            tokio::task::spawn_blocking(move || {
                let file = std::fs::File::open(&staged_path)
                    .map_err(|e| format!("Cannot open staged package: {e}"))?;
                parse_nuspec_from_reader(file)
            })
        })
        .await
        .map_err(|e| e.into_response())?
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("nuspec parse task failed: {e}"),
            )
                .into_response()
        })?
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                format!("Failed to read .nuspec from package: {e}"),
            )
                .into_response()
        })?
    };

    let package_id = nuspec.id.to_lowercase();
    let version = nuspec.version.clone();

    if package_id.is_empty() || version.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "Package ID and version are required in .nuspec",
        )
            .into_response());
    }

    let size_bytes = staged.size_bytes();
    let filename = build_nupkg_filename(&package_id, &version);
    let artifact_path = build_nuget_artifact_path(&package_id, &version);

    // #3976: `packages` is `UNIQUE (repository_id, name)`, which is
    // case-sensitive while a NuGet id is not, so the catalog write below takes
    // ONE name, resolved here: the casing an earlier push of this id already
    // registered, or, for an id the catalog has not seen, the casing the
    // `.nuspec` declares. (#6346: the upload service no longer writes a second
    // catalog row of its own for this push.) `artifacts.name` stays
    // lowercased -- every NuGet read compares `LOWER(name)` and none of them
    // read `packages`.
    let catalog_name = existing_catalog_name(&state.db, repo.id, &package_id)
        .await
        .unwrap_or_else(|| nuspec.id.clone());

    // GHSA-vcq6-8hxw-4q67: the .nuspec id/version come from substring XML
    // extraction with no validation and are spliced into the path verbatim;
    // reject traversal at ingest.
    crate::services::upload_service::validate_artifact_path(&artifact_path)
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()).into_response())?;

    // Converge onto the shared content-addressed streaming service method:
    // deduplication, the release-immutability backstop (a duplicate id.version or
    // a different-bytes swap of a released coordinate -> 409), ON CONFLICT
    // tombstone resurrection, quarantine hold, and peer sync fan-out. New uploads
    // store under the content-addressed SHA-256 key; OLD `nuget/...` rows keep
    // their storage_key (download reads storage_key per-row) — no migration.
    let storage = state
        .storage_for_repo(&repo.storage_location())
        .map_err(|e| e.into_response())?;
    let artifact_service = state.create_artifact_service(storage);
    let content = staged.upload_content().await?;
    // #6383: the `nuget` document the feed is served from commits in the same
    // transaction as the artifact row. Written after the commit with its
    // result discarded, a failure there (a pool timeout) left a stored package
    // without its metadata and out of the feed.
    let artifact = artifact_service
        .upload_content_with_commit_metadata(
            repo.id,
            &artifact_path,
            &package_id,
            Some(&version),
            "application/octet-stream",
            content,
            digests,
            size_bytes,
            Some(user_id),
            // #4889: queue after the commit below.
            false,
            // #6346: registered once, below, under `catalog_name` and with the
            // `.nuspec` description.
            crate::services::artifact_service::CatalogRegistration::Caller,
            None,
            Some(crate::services::artifact_service::CommitMetadata {
                format: "nuget",
                metadata: build_nuget_push_metadata(&nuspec),
            }),
        )
        .await
        .map_err(|e| e.into_response())?;
    // The staging copy is no longer needed once the service has consumed it.
    staged.discard().await;

    // #4889: the metadata document is now written, so a worker that claims the
    // task immediately can send it. The helper also applies the #4725 guard
    // that stops a replication write from fanning back out.
    super::queue_push_sync_tasks_for_upload(
        &state.db,
        &headers,
        repo.id,
        artifact.id,
        &artifact_path,
        size_bytes,
    )
    .await;

    // Populate packages / package_versions tables (best-effort) so the
    // package shows up in the UI Packages tab. Mirrors npm.rs / pypi.rs.
    let description = if nuspec.description.is_empty() {
        None
    } else {
        Some(nuspec.description.as_str())
    };
    crate::services::package_service::PackageService::new(state.db.clone())
        .try_create_or_update_from_artifact(
            repo.id,
            &catalog_name,
            &version,
            size_bytes,
            &artifact.checksum_sha256,
            description,
            Some(serde_json::json!({ "format": "nuget" })),
        )
        .await;

    // Update repository timestamp.
    let _ = sqlx::query!(
        "UPDATE repositories SET updated_at = NOW() WHERE id = $1",
        repo.id,
    )
    .execute(&state.db)
    .await;

    info!(
        "NuGet push: {} {} ({}) to repo {}",
        nuspec.id, version, filename, repo_key
    );

    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .body(Body::empty())
        .unwrap())
}

// ---------------------------------------------------------------------------
// .nupkg / .nuspec helpers
// ---------------------------------------------------------------------------

/// Metadata extracted from a .nuspec file.
pub(crate) struct NuspecInfo {
    pub(crate) id: String,
    pub(crate) version: String,
    pub(crate) description: String,
    pub(crate) authors: String,
    pub(crate) license: Option<String>,
    pub(crate) project_url: Option<String>,
    pub(crate) dependency_groups: Vec<NuspecDependencyGroup>,
}

/// One dependency group of a `.nuspec`, as stored under `dependencyGroups` in
/// the package's `nuget` metadata document (#6647). The flat, group-less form
/// is one group without a target framework.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NuspecDependencyGroup {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) target_framework: Option<String>,
    #[serde(default)]
    pub(crate) dependencies: Vec<NuspecDependency>,
}

/// One `<dependency>`: its id and the version range exactly as declared.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct NuspecDependency {
    pub(crate) id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) version: Option<String>,
}

/// Only the `<dependencies>` of a `.nuspec`: every other element is ignored,
/// so a manifest the full [`NuSpec`](crate::formats::nuget::NuSpec) model
/// rejects (`<requireLicenseAcceptance>False</...>`) still yields them.
#[derive(serde::Deserialize)]
struct NuspecDependenciesDocument {
    metadata: NuspecDependenciesMetadata,
}

#[derive(serde::Deserialize)]
struct NuspecDependenciesMetadata {
    #[serde(default)]
    dependencies: Option<crate::formats::nuget::NuSpecDependencies>,
}

/// The dependency groups a `.nuspec` declares. Grouped manifests win over the
/// flat form, as in NuGet's own `NuspecReader`. A manifest whose dependencies
/// cannot be read declares none: it does not fail the push.
fn nuspec_dependency_groups(nuspec_xml: &str) -> Vec<NuspecDependencyGroup> {
    let xml = nuspec_xml.trim_start_matches(|c: char| c != '<');
    let dependencies = match quick_xml::de::from_str::<NuspecDependenciesDocument>(xml) {
        Ok(document) => document.metadata.dependencies,
        Err(e) => {
            warn!(error = %e, "NuGet .nuspec dependencies could not be read; recording none");
            return Vec::new();
        }
    };
    let Some(dependencies) = dependencies else {
        return Vec::new();
    };
    let dependency = |d: crate::formats::nuget::NuSpecDependency| {
        (!d.id.trim().is_empty()).then(|| NuspecDependency {
            id: d.id.trim().to_string(),
            version: d
                .version
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty()),
        })
    };
    if !dependencies.groups.is_empty() {
        return dependencies
            .groups
            .into_iter()
            .map(|group| NuspecDependencyGroup {
                target_framework: group
                    .target_framework
                    .map(|t| t.trim().to_string())
                    .filter(|t| !t.is_empty()),
                dependencies: group
                    .dependencies
                    .into_iter()
                    .filter_map(dependency)
                    .collect(),
            })
            .collect();
    }
    let flat: Vec<NuspecDependency> = dependencies
        .dependencies
        .into_iter()
        .filter_map(dependency)
        .collect();
    if flat.is_empty() {
        return Vec::new();
    }
    vec![NuspecDependencyGroup {
        target_framework: None,
        dependencies: flat,
    }]
}

/// The dependency groups a stored `nuget` metadata document carries, `None`
/// when it predates #6647 and has no `dependencyGroups` key at all.
fn stored_dependency_groups(
    metadata: Option<&serde_json::Value>,
) -> Option<Vec<NuspecDependencyGroup>> {
    let groups = metadata?.get("dependencyGroups")?;
    Some(serde_json::from_value(groups.clone()).unwrap_or_default())
}

/// NuGet's normalized form of one range endpoint, with the release label's
/// case as declared (`1.0-Beta` is `1.0.0-Beta`).
fn normalized_range_endpoint(version: &str) -> Option<String> {
    let normalized = crate::formats::nuget::NugetHandler::normalized_version(version)?;
    let declared = version.trim();
    let declared = declared.split_once('+').map_or(declared, |(v, _)| v);
    Some(
        match (normalized.split_once('-'), declared.split_once('-')) {
            (Some((numbers, _)), Some((_, label))) => format!("{numbers}-{label}"),
            _ => normalized,
        },
    )
}

/// The range a registration reports for a declared dependency version, the
/// way nuget.org writes it: a bare version is a minimum (`4.3` is
/// `[4.3.0, )`), an interval gets its endpoints normalized, and no version is
/// any. `None` for a version that is not a NuGet range (`$version$`).
fn nuget_dependency_range(version: Option<&str>) -> Option<String> {
    let Some(version) = version.map(str::trim).filter(|v| !v.is_empty()) else {
        return Some("(, )".to_string());
    };
    let open = version.chars().next()?;
    if open != '[' && open != '(' {
        return normalized_range_endpoint(version).map(|min| format!("[{min}, )"));
    }
    let close = version.chars().last()?;
    if (close != ']' && close != ')') || version.len() < 2 {
        return None;
    }
    let inner = &version[1..version.len() - 1];
    let Some((min, max)) = inner.split_once(',') else {
        // `[1.0]` is exactly 1.0.0, the only one-endpoint form.
        if open != '[' || close != ']' {
            return None;
        }
        return normalized_range_endpoint(inner).map(|exact| format!("[{exact}]"));
    };
    let endpoint = |v: &str| -> Option<Option<String>> {
        let v = v.trim();
        if v.is_empty() {
            Some(None)
        } else {
            normalized_range_endpoint(v).map(Some)
        }
    };
    let (min, max) = (endpoint(min)?, endpoint(max)?);
    if min.is_none() && max.is_none() {
        return Some("(, )".to_string());
    }
    Some(format!(
        "{open}{}, {}{close}",
        min.unwrap_or_default(),
        max.unwrap_or_default()
    ))
}

/// The V3 `dependencyGroups` of a registration catalog entry (#6647).
/// `entry_id` is the catalog entry's `@id`, `base` the repository's NuGet base
/// URL the dependency's own registration is linked under.
fn registration_dependency_groups(
    groups: &[NuspecDependencyGroup],
    entry_id: &str,
    base: &str,
) -> Vec<serde_json::Value> {
    groups
        .iter()
        .map(|group| {
            let group_id = match &group.target_framework {
                Some(tfm) => format!("{entry_id}/dependencygroup/{}", tfm.to_lowercase()),
                None => format!("{entry_id}/dependencygroup"),
            };
            let dependencies: Vec<serde_json::Value> = group
                .dependencies
                .iter()
                .map(|dep| {
                    let id_lower = dep.id.to_lowercase();
                    let range = nuget_dependency_range(dep.version.as_deref()).unwrap_or_else(|| {
                        warn!(
                            dependency = %dep.id,
                            version = dep.version.as_deref().unwrap_or(""),
                            "NuGet dependency version is not a valid range; reporting any version"
                        );
                        "(, )".to_string()
                    });
                    serde_json::json!({
                        "@id": format!("{group_id}/{id_lower}"),
                        "@type": "PackageDependency",
                        "id": dep.id,
                        "range": range,
                        "registration": format!(
                            "{base}/v3/registration/{}/index.json",
                            urlencoding::encode(&id_lower)
                        ),
                    })
                })
                .collect();
            let mut value = serde_json::json!({
                "@id": group_id,
                "@type": "PackageDependencyGroup",
                "dependencies": dependencies,
            });
            if let Some(tfm) = &group.target_framework {
                value["targetFramework"] = serde_json::json!(tfm);
            }
            value
        })
        .collect()
}

/// Parse optional display fields separately. An invalid optional license
/// must not discard the dependency groups the feed serves (#6647).
fn nuspec_display_fields(xml: &str) -> (Option<String>, Option<String>) {
    #[derive(serde::Deserialize)]
    struct Document {
        metadata: Fields,
    }
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Fields {
        license: Option<crate::formats::nuget::NuSpecLicense>,
        project_url: Option<String>,
    }
    let Ok(document) =
        quick_xml::de::from_str::<Document>(xml.trim_start_matches(|c: char| c != '<'))
    else {
        return (None, None);
    };
    let expression = document
        .metadata
        .license
        .filter(|license| {
            license
                .license_type
                .as_deref()
                .is_some_and(|kind| kind.eq_ignore_ascii_case("expression"))
        })
        .and_then(|license| license.value)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    (expression, document.metadata.project_url)
}

/// Parse the .nuspec XML from inside a .nupkg (ZIP) archive.
///
/// Reads directly from any `Read + Seek` source — the push and generic-upload
/// paths pass the SEEKABLE staged scratch `File` so the archive is never
/// re-buffered in memory. Uses simple string matching rather than a full XML
/// parser.
pub(crate) fn parse_nuspec_from_reader<R: std::io::Read + std::io::Seek>(
    reader: R,
) -> Result<NuspecInfo, String> {
    // Bound the decompression: entry-count cap + per-metadata-entry cap so a
    // crafted .nupkg cannot inflate the .nuspec unbounded during metadata
    // parsing (#2556). Zip is random-access, so unmatched entries are never
    // inflated.
    let nuspec_bytes = crate::util::bounded_archive::read_metadata_from_zip(reader, |name| {
        name.ends_with(".nuspec")
    })
    .map_err(|e| e.to_string())?
    .ok_or_else(|| "No .nuspec file found in package".to_string())?;
    let nuspec_xml =
        String::from_utf8(nuspec_bytes).map_err(|e| format!("Cannot read .nuspec: {}", e))?;

    if nuspec_xml.is_empty() {
        return Err("No .nuspec file found in package".to_string());
    }

    // Simple tag extraction.
    let id = extract_xml_tag(&nuspec_xml, "id").unwrap_or_default();
    let version = extract_xml_tag(&nuspec_xml, "version").unwrap_or_default();
    let description = extract_xml_tag(&nuspec_xml, "description").unwrap_or_default();
    let authors = extract_xml_tag(&nuspec_xml, "authors").unwrap_or_default();
    let dependency_groups = nuspec_dependency_groups(&nuspec_xml);
    let (license, project_url) = nuspec_display_fields(&nuspec_xml);

    Ok(NuspecInfo {
        id,
        version,
        description,
        authors,
        license,
        project_url,
        dependency_groups,
    })
}

/// Extract the text content of a simple XML tag (no attributes, no nesting).
/// e.g. `<id>Foo</id>` returns `Some("Foo")`.
fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}", tag);
    let close = format!("</{}>", tag);

    let start_pos = xml.find(&open)?;
    // Skip past the opening tag (handle possible attributes or xmlns).
    let after_open = &xml[start_pos + open.len()..];
    let content_start = after_open.find('>')? + 1;
    let content = &after_open[content_start..];
    let end_pos = content.find(&close)?;
    Some(content[..end_pos].trim().to_string())
}

// ---------------------------------------------------------------------------
// Path/URL builders (single source of truth; unit tests pin these against
// hardcoded literals so a format change here fails the tests — #2657)
// ---------------------------------------------------------------------------

/// Build the base URL for NuGet service index resources from the request base
/// (`{scheme}://{host}`) and repo key.
fn build_nuget_base_url(request_base: &str, repo_key: &str) -> String {
    format!("{}/nuget/{}", request_base, repo_key)
}

/// Build the flatcontainer versions JSON response.
fn build_flatcontainer_versions_json(versions: &[String]) -> serde_json::Value {
    serde_json::json!({
        "versions": versions
    })
}

/// Build the canonical `.nupkg` filename (`{id}.{version}.nupkg`; the caller
/// passes the lowercased package id).
fn build_nupkg_filename(package_id: &str, version: &str) -> String {
    format!("{}.{}.nupkg", package_id, version)
}

/// Build the NuGet artifact path for a .nupkg.
fn build_nuget_artifact_path(package_id: &str, version: &str) -> String {
    let filename = build_nupkg_filename(package_id, version);
    format!("{}/{}/{}", package_id, version, filename)
}

/// Build the NuGet push metadata JSON.
pub(crate) fn build_nuget_push_metadata(info: &NuspecInfo) -> serde_json::Value {
    serde_json::json!({
        "id": info.id,
        "version": info.version,
        "description": info.description,
        "authors": info.authors,
        "license": info.license,
        "projectUrl": info.project_url,
        "filename": build_nupkg_filename(&info.id.to_lowercase(), &info.version),
        "dependencyGroups": info.dependency_groups,
    })
}

/// Build the search pattern for NuGet package queries.
///
/// #3557: the free-text term is a literal substring, so `%`/`_`/`\` in it
/// must match themselves; escaped here and matched under `ESCAPE '\'`.
fn build_nuget_search_pattern(query_term: &str) -> String {
    format!(
        "%{}%",
        crate::api::handlers::escape_like_literal(&query_term.to_lowercase())
    )
}

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::to_bytes;
    use axum::http::HeaderValue;
    use bytes::Bytes;
    use chrono::Utc;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use sha2::{Digest, Sha256};
    use std::sync::Arc;

    fn lazy_pool() -> sqlx::PgPool {
        use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
        PgPoolOptions::new()
            .max_connections(1)
            .acquire_timeout(std::time::Duration::from_secs(1))
            .connect_lazy_with(
                PgConnectOptions::new()
                    .host("127.0.0.1")
                    .port(1)
                    .username("invalid")
                    .password("invalid")
                    .database("invalid"),
            )
    }

    fn test_state_with_secret(secret: &str) -> SharedState {
        let config = crate::config::Config {
            jwt_secret: secret.to_string(),
            ..crate::config::Config::default()
        };

        let storage_root =
            std::env::temp_dir().join(format!("ak-nuget-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&storage_root).expect("create temp storage dir");

        let storage: Arc<dyn crate::storage::StorageBackend> =
            Arc::new(crate::storage::filesystem::FilesystemStorage::new(
                storage_root.to_str().expect("utf8 storage path"),
            ));
        let registry = Arc::new(crate::storage::StorageRegistry::new(
            std::collections::HashMap::new(),
            "filesystem".to_string(),
        ));

        Arc::new(crate::api::AppState::new(
            config,
            lazy_pool(),
            storage,
            registry,
        ))
    }

    fn mint_access_jwt(secret: &str, username: &str) -> String {
        let now = Utc::now().timestamp();
        let claims = crate::services::auth_service::Claims {
            sub: uuid::Uuid::new_v4(),
            username: username.to_string(),
            email: format!("{}@example.test", username),
            is_admin: false,
            is_service_account: false,
            allowed_repo_ids: None,
            iat: now,
            iat_ms: Some(Utc::now().timestamp_millis()),
            exp: now + 300,
            token_type: "access".to_string(),
            jti: None,
            family_id: None,
            root_family_id: None,
            scan_pull_repo: None,
            scopes: None,
            session: false,
        };
        encode(
            &Header::default(),
            &claims,
            &EncodingKey::from_secret(secret.as_bytes()),
        )
        .expect("encode jwt")
    }

    /// The handler must never authenticate a push itself.
    ///
    /// `repo_visibility_middleware` is the single credential authority for
    /// format routes: it resolves `X-NuGet-ApiKey` on the push route (#2642)
    /// and 401s an unauthenticated or invalid-credential write before this
    /// handler runs. The handler previously carried its own `X-NuGet-ApiKey`
    /// fallback (`user:pass` -> `authenticate()`, or a raw JWT); those shapes
    /// are unreachable now, and that path was strictly weaker — it could only
    /// reach `require_scope_response` with `None`, which is a no-op that skips
    /// the GHSA-vvc3-h39c-mrq5 write-scope check.
    ///
    /// Pin the deletion: a missing auth extension is 401 no matter what the
    /// header carries, so the parallel auth path cannot be reintroduced by
    /// accident.
    #[tokio::test]
    async fn test_push_package_rejects_unauthenticated_push_whatever_the_api_key_header() {
        let secret = "test-secret-at-least-32-bytes-long-for-testing";
        let jwt = mint_access_jwt(secret, "ci-user");

        // No header, plus both credential shapes the removed fallback accepted.
        let api_keys = [
            None,
            Some(format!("ci-user:{}", jwt)),
            Some(jwt.clone()),
            Some("apikey-value".to_string()),
        ];

        for api_key in api_keys {
            let state = test_state_with_secret(secret);
            let mut headers = HeaderMap::new();
            if let Some(key) = &api_key {
                headers.insert(
                    "X-NuGet-ApiKey",
                    HeaderValue::from_str(key).expect("api key header"),
                );
            }

            let resp = push_package(
                State(state),
                Extension(None),
                Path("nuget-test".to_string()),
                headers,
                Body::from("dummy"),
            )
            .await
            .expect_err("no auth extension must fail before repo resolution");

            assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
            let body = to_bytes(resp.into_body(), usize::MAX)
                .await
                .expect("read body");
            assert_eq!(
                std::str::from_utf8(&body).unwrap(),
                "Authentication required",
                "X-NuGet-ApiKey {api_key:?} must not authenticate at the handler"
            );
        }
    }

    // NOTE: the test-local `build_registration_item` / `build_nuget_service_index`
    // copies were removed (#2657). They fabricated advertised-URL documents and
    // asserted a builder matched its own literal, so they could not catch a
    // production document advertising a URL that 404s — the exact class behind
    // #2587. The registration leaf `@id` those copies emitted
    // (`.../registration/{id}/{version}.json`) is a route the server does NOT
    // serve; production emits `.../index.json#{version}` instead. The real
    // service-index resources, registration leaf `@id`, and `packageContent`
    // are now driven through the mounted router in
    // `read_db_tests::test_advertised_v3_urls_resolve_against_real_router`.

    // -----------------------------------------------------------------------
    // Upstream search proxying (#3130)
    // -----------------------------------------------------------------------

    /// A minimal upstream service index advertising search under `@type`
    /// `search_type`, with resources on the same host as the index itself.
    fn upstream_index_with_search_type(search_type: &str) -> serde_json::Value {
        serde_json::json!({
            "version": "3.0.0",
            "resources": [
                {
                    "@id": "https://feed.example.com/v3/registration/",
                    "@type": "RegistrationsBaseUrl"
                },
                {
                    "@id": "https://feed.example.com/v3-flatcontainer/",
                    "@type": "PackageBaseAddress/3.0.0"
                },
                {
                    "@id": "https://feed.example.com/query",
                    "@type": search_type
                }
            ]
        })
    }

    #[test]
    fn test_parse_upstream_resources_picks_each_search_query_service_spelling() {
        // NuGet feeds advertise the search resource under several `@type`
        // spellings; each must resolve the search base (#3130).
        for search_type in [
            "SearchQueryService",
            "SearchQueryService/3.0.0-beta",
            "SearchQueryService/3.0.0-rc",
        ] {
            let parsed = parse_upstream_resources(&upstream_index_with_search_type(search_type));
            assert_eq!(
                parsed.search_base.as_deref(),
                Some("https://feed.example.com/query"),
                "@type {search_type} must resolve the search base"
            );
        }
    }

    #[test]
    fn test_parse_upstream_resources_no_search_resource() {
        let index = serde_json::json!({
            "version": "3.0.0",
            "resources": [
                {"@id": "https://feed.example.com/v3/registration/", "@type": "RegistrationsBaseUrl"}
            ]
        });
        assert_eq!(parse_upstream_resources(&index).search_base, None);
    }

    #[test]
    fn test_parse_upstream_resources_picks_autocomplete_service_spelling() {
        for autocomplete_type in [
            "SearchAutocompleteService",
            "SearchAutocompleteService/3.0.0-rc",
        ] {
            let index = serde_json::json!({
                "resources": [{
                    "@id": "https://feed.example.com/autocomplete/",
                    "@type": autocomplete_type,
                }]
            });
            assert_eq!(
                parse_upstream_resources(&index)
                    .autocomplete_base
                    .as_deref(),
                Some("https://feed.example.com/autocomplete"),
                "@type {autocomplete_type} must resolve the autocomplete base"
            );
        }
    }

    #[test]
    fn test_build_autocomplete_fetch_query_forwards_only_the_requested_mode() {
        // A version listing forwards `id` and never the paging of an id listing.
        let versions = AutocompleteQuery {
            q: Some("ignored".to_string()),
            id: Some("Newtonsoft.Json".to_string()),
            skip: Some(5),
            take: Some(5),
            prerelease: Some(true),
            sem_ver_level: Some("2.0.0".to_string()),
        };
        assert_eq!(
            build_autocomplete_fetch_query(&versions),
            "prerelease=true&id=Newtonsoft.Json&semVerLevel=2.0.0"
        );
        // An id listing forwards `q` encoded, plus clamped paging.
        let ids = AutocompleteQuery {
            q: Some("Newtonsoft & Co".to_string()),
            skip: Some(-3),
            take: Some(5000),
            ..Default::default()
        };
        assert_eq!(
            build_autocomplete_fetch_query(&ids),
            "prerelease=false&q=Newtonsoft%20%26%20Co&skip=0&take=100"
        );
        assert_eq!(
            build_autocomplete_fetch_query(&AutocompleteQuery::default()),
            "prerelease=false&q=&skip=0&take=20"
        );
    }

    #[test]
    fn test_autocomplete_paging_defaults_and_clamps() {
        assert_eq!(AutocompleteQuery::default().paging(), (0, 20));
        let explicit = AutocompleteQuery {
            skip: Some(10),
            take: Some(3),
            ..Default::default()
        };
        assert_eq!(explicit.paging(), (10, 3));
        let negative = AutocompleteQuery {
            take: Some(-1),
            ..Default::default()
        };
        assert_eq!(negative.paging(), (0, 0));
    }

    #[test]
    fn test_merge_autocomplete_data_dedupes_case_insensitively() {
        let mut data = vec!["Local.Package".to_string(), "Already.Here".to_string()];
        merge_autocomplete_data(
            &mut data,
            [
                "local.package".to_string(),
                "REMOTE.Package".to_string(),
                "already.here".to_string(),
            ],
            usize::MAX,
        );
        assert_eq!(data, ["Local.Package", "Already.Here", "REMOTE.Package"]);
    }

    #[test]
    fn test_merge_autocomplete_data_stops_at_the_limit() {
        let mut data = vec!["A".to_string()];
        merge_autocomplete_data(
            &mut data,
            ["a".to_string(), "B".to_string(), "C".to_string()],
            2,
        );
        assert_eq!(data, ["A", "B"]);
        // Already at the limit: nothing is added.
        merge_autocomplete_data(&mut data, ["D".to_string()], 2);
        assert_eq!(data, ["A", "B"]);
    }

    #[test]
    fn test_autocomplete_strings_reads_only_string_data() {
        let document = serde_json::json!({"totalHits": 3, "data": ["A", 1, "B"]});
        assert_eq!(autocomplete_strings(&document), ["A", "B"]);
        assert!(autocomplete_strings(&serde_json::json!({"totalHits": 0})).is_empty());
    }

    #[test]
    fn test_merge_versions_case_insensitive_keeps_existing_and_unique_incoming() {
        let mut versions = vec!["1.0.0".to_string(), "1.5.0-Beta".to_string()];
        merge_versions_case_insensitive(
            &mut versions,
            vec![
                "1.0.0".to_string(),
                "1.5.0-beta".to_string(),
                "2.0.0".to_string(),
            ],
        );
        assert_eq!(versions, ["1.0.0", "1.5.0-Beta", "2.0.0"]);
    }

    #[test]
    fn test_authored_or_stored_falls_back_to_the_stored_name() {
        let mut authored = std::collections::HashMap::new();
        authored.insert("a.b".to_string(), "A.B".to_string());
        assert_eq!(authored_or_stored(&authored, "a.b"), "A.B");
        assert_eq!(authored_or_stored(&authored, "A.b"), "A.B");
        assert_eq!(authored_or_stored(&authored, "c.d"), "c.d");
    }

    #[test]
    fn test_registration_fetch_url_appends_encoded_segments() {
        assert_eq!(
            registration_fetch_url(
                "https://feed.example.com/v3/registration",
                "serilog",
                &["page", "0.1.6", "1.2.47.json"],
            )
            .unwrap(),
            "https://feed.example.com/v3/registration/serilog/page/0.1.6/1.2.47.json"
        );
        // A trailing slash on the base does not double the separator, and a
        // reserved character is encoded instead of starting a query.
        assert_eq!(
            registration_fetch_url("https://feed.example.com/reg/", "a?b", &["index.json"])
                .unwrap(),
            "https://feed.example.com/reg/a%3Fb/index.json"
        );
    }

    #[test]
    fn test_registration_fetch_url_rejects_unusable_bases() {
        for base in ["http://", "mailto:someone@example.com"] {
            let err = registration_fetch_url(base, "serilog", &["index.json"])
                .expect_err("an unusable base must be refused");
            assert_eq!(err.status(), StatusCode::BAD_GATEWAY, "{base}");
        }
    }

    #[test]
    fn test_guard_off_origin_capable_base_names_the_resource() {
        let err = guard_off_origin_capable_base(
            Some(&"ftp://feed.example.com/autocomplete".to_string()),
            "https://feed.example.com/v3/index.json",
            "SearchAutocompleteService",
        )
        .expect_err("a non-http base must be refused");
        assert_eq!(err.status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn test_registration_path_inputs_are_normalized_or_rejected() {
        assert_eq!(
            normalize_registration_package_id("Newtonsoft.Json_13").unwrap(),
            "newtonsoft.json_13"
        );
        for package_id in ["", "../package", "package/name", "package?x=1"] {
            assert!(normalize_registration_package_id(package_id).is_err());
        }

        assert_eq!(
            parse_registration_subpath("page/1.0.0/2.0.0.json").unwrap(),
            ["page", "1.0.0", "2.0.0.json"]
        );
        for subpath in [
            "",
            "page/../index.json",
            "page/file.txt",
            "page/file?x.json",
            "page/file%2Fother.json",
            "page/file\\name.json",
        ] {
            assert!(parse_registration_subpath(subpath).is_err(), "{subpath}");
        }
    }

    #[test]
    fn test_guard_search_base_same_origin_is_credentialed() {
        // A same-origin search base fetches exactly as before: with the
        // repo's configured upstream credentials (`same_origin == true`).
        let upstream = "https://feed.example.com/v3/index.json";
        let same_origin = Some("https://feed.example.com/query".to_string());
        let (base, credentialed) = guard_search_base(same_origin.as_ref(), upstream)
            .expect("same-origin SearchQueryService is allowed");
        assert_eq!(base, "https://feed.example.com/query");
        assert!(credentialed, "same-origin search base fetches credentialed");
    }

    #[test]
    fn test_guard_search_base_off_origin_allowed_but_anonymous() {
        // nuget.org advertises SearchQueryService on azuresearch-*.nuget.org
        // while index.json lives on api.nuget.org: an off-origin search base
        // is ALLOWED, but flagged for an anonymous (credential-free) fetch —
        // the #2925 invariant is enforced by stripping credentials, not by
        // refusing the fetch.
        let upstream = "https://api.nuget.org/v3/index.json";
        let off_origin = Some("https://azuresearch-usnc.nuget.org/query".to_string());
        let (base, credentialed) = guard_search_base(off_origin.as_ref(), upstream)
            .expect("off-origin SearchQueryService is allowed (anonymous)");
        assert_eq!(base, "https://azuresearch-usnc.nuget.org/query");
        assert!(
            !credentialed,
            "off-origin search base must never fetch with the repo's configured credentials"
        );
    }

    #[test]
    fn test_guard_search_base_rejects_non_http_and_missing() {
        let upstream = "https://feed.example.com/v3/index.json";
        // A non-http(s) base is still refused.
        let ftp = Some("ftp://feed.example.com/query".to_string());
        let err = guard_search_base(ftp.as_ref(), upstream)
            .expect_err("non-http(s) SearchQueryService must be refused");
        assert_eq!(err.status(), StatusCode::BAD_GATEWAY);
        // A feed that advertises no search resource is refused (the caller
        // degrades to the local result).
        let err = guard_search_base(None, upstream)
            .expect_err("absent SearchQueryService must be refused");
        assert_eq!(err.status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn test_guard_upstream_base_registration_still_rejects_off_origin() {
        // #2925 regression pin: the search-only anonymous allowance must NOT
        // leak into registration / flat-container resolution — those remain
        // origin-pinned and refuse an off-origin base outright.
        let upstream = "https://feed.example.com/v3/index.json";
        let off_origin = Some("https://evil.example.net/reg".to_string());
        let err = guard_upstream_base(off_origin.as_ref(), upstream, "RegistrationsBaseUrl")
            .expect_err("off-origin RegistrationsBaseUrl must be refused");
        assert_eq!(err.status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn test_rewrite_search_payload_rebinds_registration_urls_to_proxy() {
        // The upstream search payload embeds upstream registration URLs; they
        // must be rewritten to AK's own base so the client's follow-up
        // registration fetches come back through the proxy.
        let resources = NugetUpstreamResources {
            registration_base: Some("https://feed.example.com/v3/registration".to_string()),
            package_base: Some("https://feed.example.com/v3-flatcontainer".to_string()),
            search_base: Some("https://feed.example.com/query".to_string()),
            ..Default::default()
        };
        let body = r#"{"totalHits":1,"data":[{
            "@id":"https://feed.example.com/v3/registration/newtonsoft.json/index.json",
            "registration":"https://feed.example.com/v3/registration/newtonsoft.json/index.json",
            "id":"Newtonsoft.Json",
            "versions":[{"version":"13.0.1",
                "@id":"https://feed.example.com/v3/registration/newtonsoft.json/13.0.1.json"}]
        }]}"#;
        let out = rewrite_v3_registration(body, &resources, "http://ak.local:8080", "nuget-remote");
        assert!(
            out.contains(
                "http://ak.local:8080/nuget/nuget-remote/v3/registration/newtonsoft.json/index.json"
            ),
            "registration URLs must be rebound to the proxy: {out}"
        );
        assert!(
            !out.contains("https://feed.example.com/v3/registration"),
            "no upstream registration URL may survive the rewrite: {out}"
        );
    }

    #[test]
    fn test_search_cache_key_encodes_every_parameter() {
        // Regression test for cross-query cache contamination: the proxy-cache
        // key must differ whenever any search parameter differs, or every
        // query would serve the first query's cached results.
        let base = build_search_cache_key("newtonsoft", 0, 20, false);
        assert_ne!(base, build_search_cache_key("serilog", 0, 20, false), "q");
        assert_ne!(
            base,
            build_search_cache_key("newtonsoft", 5, 20, false),
            "skip"
        );
        assert_ne!(
            base,
            build_search_cache_key("newtonsoft", 0, 50, false),
            "take"
        );
        assert_ne!(
            base,
            build_search_cache_key("newtonsoft", 0, 20, true),
            "prerelease"
        );

        // Deterministic normalization: equivalent queries share a key.
        assert_eq!(base, build_search_cache_key("NewtonSoft", 0, 20, false));
    }

    #[test]
    fn test_search_fetch_query_encodes_user_controlled_q() {
        // `q` is attacker/user-controlled free text: it must not be able to
        // inject extra query parameters or break out of the URL.
        let query = build_search_fetch_query("a&take=1000#frag", 0, 20, false);
        assert_eq!(
            query,
            "q=a%26take%3D1000%23frag&skip=0&take=20&prerelease=false"
        );
    }

    #[test]
    fn test_merge_upstream_search_data_dedupes_and_recomputes_latest() {
        let mut data = vec![serde_json::json!({"id": "Newtonsoft.Json", "version": "1.0.0-local"})];
        let upstream = serde_json::json!({
            "totalHits": 3,
            "data": [
                {"id": "newtonsoft.json", "version": "13.0.1"},
                {"id": "Serilog", "version": "3.1.1"},
                {"id": "Dapper", "version": "2.1.0"}
            ]
        });
        let added = merge_upstream_search_data_with_prerelease(&mut data, &upstream, 2, false);
        assert_eq!(added, 1, "bounded by take and deduped case-insensitively");
        assert_eq!(data.len(), 2);
        assert_eq!(
            data[0]["version"], "13.0.1",
            "the merged package reports the highest version across members"
        );
        assert_eq!(data[1]["id"], "Serilog");
    }

    #[test]
    fn test_merge_upstream_search_data_unions_duplicate_versions_and_updates_latest() {
        let mut data = vec![serde_json::json!({
            "id": "Inoa.Cli",
            "version": "1.15.1",
            "versions": [{"version": "1.15.1"}]
        })];
        let upstream = serde_json::json!({
            "data": [{
                "id": "inoa.cli",
                "version": "1.77.0",
                "versions": [
                    {"version": "1.76.2"},
                    {"version": "1.77.0"},
                    {"version": "1.77.0-rc.1"}
                ]
            }]
        });

        let added = merge_upstream_search_data_with_prerelease(&mut data, &upstream, 1, false);
        assert_eq!(added, 0, "the duplicate package must not be added twice");
        assert_eq!(data.len(), 1);
        assert_eq!(data[0]["version"], "1.77.0");
        let versions: Vec<&str> = data[0]["versions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|version| version["version"].as_str())
            .collect();
        assert_eq!(versions, ["1.15.1", "1.76.2", "1.77.0", "1.77.0-rc.1"]);

        merge_upstream_search_data_with_prerelease(&mut data, &upstream, 1, true);
        assert_eq!(data[0]["version"], "1.77.0-rc.1");
    }

    /// A full page drops new ids but must keep scanning: a duplicate listed
    /// after a dropped id still merges its versions (#4976).
    #[test]
    fn test_merge_upstream_search_data_merges_duplicates_after_a_dropped_id() {
        let mut data = vec![serde_json::json!({
            "id": "Inoa.Cli",
            "version": "1.15.1",
            "versions": [{"version": "1.15.1"}]
        })];
        let upstream = serde_json::json!({
            "data": [
                {"id": "Other.Pkg", "version": "9.0.0"},
                {"id": "inoa.cli", "version": "1.77.0", "versions": [{"version": "1.77.0"}]}
            ]
        });
        let added = merge_upstream_search_data_with_prerelease(&mut data, &upstream, 1, false);
        assert_eq!(added, 0);
        assert_eq!(data.len(), 1, "take stays the page bound");
        assert_eq!(
            data[0]["id"], "Inoa.Cli",
            "the first source keeps its entry"
        );
        assert_eq!(data[0]["version"], "1.77.0");
    }

    #[test]
    fn test_search_from_v2_entries_keeps_all_versions_and_selects_latest() {
        let entries = [
            V2Entry {
                id: "Inoa.Cli".to_string(),
                version: "1.15.1".to_string(),
                authors: String::new(),
                description: String::new(),
                hash_sha256_b64: None,
                size: 0,
            },
            V2Entry {
                id: "inoa.cli".to_string(),
                version: "1.77.0".to_string(),
                authors: String::new(),
                description: String::new(),
                hash_sha256_b64: None,
                size: 0,
            },
            V2Entry {
                id: "inoa.cli".to_string(),
                version: "1.77.0-rc.1".to_string(),
                authors: String::new(),
                description: String::new(),
                hash_sha256_b64: None,
                size: 0,
            },
        ];
        let result = search_from_v2_entries_paged(
            &entries,
            "https://ak.example.test",
            "nuget-all",
            false,
            0,
            i64::MAX,
        );
        assert_eq!(result["data"][0]["version"], "1.77.0");
        assert_eq!(result["data"][0]["versions"].as_array().unwrap().len(), 3);
    }

    // -----------------------------------------------------------------------
    // extract_xml_tag
    // -----------------------------------------------------------------------

    #[test]
    fn test_extract_xml_tag_simple() {
        let xml = "<id>MyPackage</id>";
        assert_eq!(extract_xml_tag(xml, "id"), Some("MyPackage".to_string()));
    }

    #[test]
    fn test_extract_xml_tag_with_whitespace() {
        let xml = "<id>  MyPackage  </id>";
        assert_eq!(extract_xml_tag(xml, "id"), Some("MyPackage".to_string()));
    }

    #[test]
    fn test_extract_xml_tag_with_namespace() {
        let xml = r#"<id xmlns="http://example.com">PackageWithNS</id>"#;
        assert_eq!(
            extract_xml_tag(xml, "id"),
            Some("PackageWithNS".to_string())
        );
    }

    #[test]
    fn test_extract_xml_tag_missing() {
        let xml = "<name>Hello</name>";
        assert_eq!(extract_xml_tag(xml, "id"), None);
    }

    #[test]
    fn test_extract_xml_tag_empty_content() {
        let xml = "<id></id>";
        assert_eq!(extract_xml_tag(xml, "id"), Some("".to_string()));
    }

    #[test]
    fn test_extract_xml_tag_in_nuspec() {
        let xml = r#"<?xml version="1.0"?>
<package xmlns="http://schemas.microsoft.com/packaging/2010/07/nuspec.xsd">
  <metadata>
    <id>Newtonsoft.Json</id>
    <version>13.0.1</version>
    <description>Popular JSON framework</description>
    <authors>James Newton-King</authors>
  </metadata>
</package>"#;
        assert_eq!(
            extract_xml_tag(xml, "id"),
            Some("Newtonsoft.Json".to_string())
        );
        assert_eq!(extract_xml_tag(xml, "version"), Some("13.0.1".to_string()));
        assert_eq!(
            extract_xml_tag(xml, "description"),
            Some("Popular JSON framework".to_string())
        );
        assert_eq!(
            extract_xml_tag(xml, "authors"),
            Some("James Newton-King".to_string())
        );
    }

    // -----------------------------------------------------------------------
    // parse_nuspec_from_nupkg (byte-slice wrapper over parse_nuspec_from_reader)
    // -----------------------------------------------------------------------

    /// Test-only convenience over [`parse_nuspec_from_reader`] for the existing
    /// in-memory `.nupkg` fixtures. Production callers pass the seekable staged
    /// `File` directly.
    fn parse_nuspec_from_nupkg(nupkg: &[u8]) -> Result<NuspecInfo, String> {
        parse_nuspec_from_reader(std::io::Cursor::new(nupkg))
    }

    #[test]
    fn test_parse_nuspec_from_nupkg_valid() {
        // Create a minimal ZIP with a .nuspec file
        let buf = Vec::new();
        let cursor = std::io::Cursor::new(buf);
        let mut zip = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file("MyPackage.nuspec", options).unwrap();
        let nuspec_content = r#"<?xml version="1.0"?>
<package>
  <metadata>
    <id>MyPackage</id>
    <version>1.2.3</version>
    <description>A test package</description>
    <authors>Test Author</authors>
  </metadata>
</package>"#;
        std::io::Write::write_all(&mut zip, nuspec_content.as_bytes()).unwrap();
        let cursor = zip.finish().unwrap();

        let result = parse_nuspec_from_nupkg(cursor.get_ref());
        assert!(result.is_ok());
        let nuspec = result.unwrap();
        assert_eq!(nuspec.id, "MyPackage");
        assert_eq!(nuspec.version, "1.2.3");
        assert_eq!(nuspec.description, "A test package");
        assert_eq!(nuspec.authors, "Test Author");
    }

    #[test]
    fn test_parse_nuspec_oversized_entry_rejected_2556() {
        // A .nuspec entry that inflates past the per-metadata-entry cap is a
        // decompression bomb and must be rejected (bounded memory), while the
        // compressed .nupkg stays tiny (highly repetitive deflate payload).
        let buf = Vec::new();
        let cursor = std::io::Cursor::new(buf);
        let mut zip = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file("Big.nuspec", options).unwrap();
        let oversized = vec![
            b'A';
            (crate::util::bounded_archive::MAX_INGEST_METADATA_ENTRY_BYTES + 1024)
                as usize
        ];
        std::io::Write::write_all(&mut zip, &oversized).unwrap();
        let cursor = zip.finish().unwrap();
        assert!(
            cursor.get_ref().len() < 128 * 1024,
            "compressed nupkg is tiny"
        );

        let result = parse_nuspec_from_nupkg(cursor.get_ref());
        assert!(result.is_err(), "oversized .nuspec must be rejected");
    }

    #[test]
    fn test_parse_nuspec_from_nupkg_no_nuspec() {
        let buf = Vec::new();
        let cursor = std::io::Cursor::new(buf);
        let mut zip = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file("readme.txt", options).unwrap();
        std::io::Write::write_all(&mut zip, b"no nuspec here").unwrap();
        let cursor = zip.finish().unwrap();

        let result = parse_nuspec_from_nupkg(cursor.get_ref());
        assert!(result.is_err());
        assert!(result.err().unwrap().contains("No .nuspec file found"));
    }

    #[test]
    fn test_parse_nuspec_from_nupkg_invalid_zip() {
        let result = parse_nuspec_from_nupkg(b"not a zip file");
        assert!(result.is_err());
        assert!(result.err().unwrap().contains("Invalid ZIP archive"));
    }

    #[test]
    fn test_parse_nuspec_missing_fields() {
        let buf = Vec::new();
        let cursor = std::io::Cursor::new(buf);
        let mut zip = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file("Partial.nuspec", options).unwrap();
        let nuspec_content = r#"<?xml version="1.0"?>
<package><metadata><id>OnlyId</id></metadata></package>"#;
        std::io::Write::write_all(&mut zip, nuspec_content.as_bytes()).unwrap();
        let cursor = zip.finish().unwrap();

        let result = parse_nuspec_from_nupkg(cursor.get_ref());
        assert!(result.is_ok());
        let nuspec = result.unwrap();
        assert_eq!(nuspec.id, "OnlyId");
        assert_eq!(nuspec.version, "");
        assert_eq!(nuspec.description, "");
        assert_eq!(nuspec.authors, "");
    }

    // -----------------------------------------------------------------------
    // NuspecInfo struct
    // -----------------------------------------------------------------------

    #[test]
    fn nuspec_display_fields_7700() {
        let xml = r#"<package><metadata><license type="expression">MIT OR Apache-2.0</license><projectUrl>https://demo.test</projectUrl></metadata></package>"#;
        assert_eq!(
            nuspec_display_fields(xml),
            (
                Some("MIT OR Apache-2.0".into()),
                Some("https://demo.test".into())
            )
        );
        assert_eq!(
            nuspec_display_fields(&xml.replace("expression", "file")).0,
            None
        );
        assert_eq!(
            nuspec_display_fields("<package><metadata/></package>"),
            (None, None)
        );
    }

    #[test]
    fn test_nuspec_info_construction() {
        let info = NuspecInfo {
            id: "TestPkg".to_string(),
            version: "2.0.0".to_string(),
            description: "A library".to_string(),
            authors: "Author Name".to_string(),
            license: None,
            project_url: None,
            dependency_groups: Vec::new(),
        };
        assert_eq!(info.id, "TestPkg");
        assert_eq!(info.version, "2.0.0");
    }

    // -----------------------------------------------------------------------
    // SearchQuery deserialization
    // -----------------------------------------------------------------------

    #[test]
    fn test_search_query_defaults() {
        let q: SearchQuery = serde_json::from_str(r#"{}"#).unwrap();
        assert!(q.q.is_none());
        assert_eq!(q.skip, None);
        assert_eq!(q.take, None);
        assert_eq!(q.prerelease, None);
    }

    #[test]
    fn test_search_query_with_values() {
        let q: SearchQuery =
            serde_json::from_str(r#"{"q":"json","skip":10,"take":50,"prerelease":true}"#).unwrap();
        assert_eq!(q.q, Some("json".to_string()));
        assert_eq!(q.skip, Some(10));
        assert_eq!(q.take, Some(50));
        assert_eq!(q.prerelease, Some(true));
    }

    // -----------------------------------------------------------------------
    // RepoInfo struct
    // -----------------------------------------------------------------------

    #[test]
    fn test_nuget_repo_info_construction() {
        let id = uuid::Uuid::new_v4();
        let info = RepoInfo {
            id,
            key: String::new(),
            storage_path: "/data/nuget".to_string(),
            storage_backend: "filesystem".to_string(),
            repo_type: "hosted".to_string(),
            upstream_url: None,
            format: "generic".to_string(),
            promotion_only: false,
            age_gate_enabled: false,
            age_gate_min_age_days: 7,
            age_gate_mode: "upstream_publish_time".to_string(),
            curation_enabled: false,
            curation_default_action: "allow".to_string(),
        };
        assert_eq!(info.repo_type, "hosted");
        assert!(info.upstream_url.is_none());
    }

    // -----------------------------------------------------------------------
    // SHA256 checksum
    // -----------------------------------------------------------------------

    #[test]
    fn test_sha256_checksum() {
        let data = b"nuget package data";
        let mut hasher = Sha256::new();
        hasher.update(data);
        let checksum = format!("{:x}", hasher.finalize());
        assert_eq!(checksum.len(), 64);
        // Same input => same output
        let mut hasher2 = Sha256::new();
        hasher2.update(data);
        let checksum2 = format!("{:x}", hasher2.finalize());
        assert_eq!(checksum, checksum2);
    }

    // -----------------------------------------------------------------------
    // Path/storage key construction
    // -----------------------------------------------------------------------

    #[test]
    fn test_nuget_artifact_path() {
        let package_id = "newtonsoft.json";
        let version = "13.0.1";
        let filename = format!("{}.{}.nupkg", package_id, version);
        let artifact_path = format!("{}/{}/{}", package_id, version, filename);
        assert_eq!(
            artifact_path,
            "newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg"
        );
    }

    #[test]
    fn test_nuget_storage_key() {
        let package_id = "newtonsoft.json";
        let version = "13.0.1";
        let filename = format!("{}.{}.nupkg", package_id, version);
        let storage_key = format!("nuget/{}/{}/{}", package_id, version, filename);
        assert_eq!(
            storage_key,
            "nuget/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg"
        );
    }

    // -----------------------------------------------------------------------
    // Service index base URL
    // -----------------------------------------------------------------------

    #[test]
    fn test_service_index_base_url() {
        let scheme = "https";
        let host = "myregistry.example.com";
        let repo_key = "nuget-hosted";
        let base = format!("{}://{}/nuget/{}", scheme, host, repo_key);
        assert_eq!(base, "https://myregistry.example.com/nuget/nuget-hosted");
    }

    #[test]
    fn test_service_index_default_host() {
        let scheme = "http";
        let host = "localhost";
        let repo_key = "main";
        let base = format!("{}://{}/nuget/{}", scheme, host, repo_key);
        assert_eq!(base, "http://localhost/nuget/main");
    }

    // -----------------------------------------------------------------------
    // build_nuget_base_url
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_nuget_base_url_https() {
        assert_eq!(
            build_nuget_base_url("https://registry.example.com", "nuget-hosted"),
            "https://registry.example.com/nuget/nuget-hosted"
        );
    }

    #[test]
    fn test_build_nuget_base_url_http_localhost() {
        assert_eq!(
            build_nuget_base_url("http://localhost", "main"),
            "http://localhost/nuget/main"
        );
    }

    #[test]
    fn test_build_nuget_base_url_with_port() {
        assert_eq!(
            build_nuget_base_url("http://localhost:8080", "nuget-local"),
            "http://localhost:8080/nuget/nuget-local"
        );
    }

    // The `build_nuget_service_index` / `build_registration_item` self-referential
    // tests were removed with their builders (#2657); the real service-index
    // resources, registration leaf `@id`, and `packageContent` are now driven
    // through the mounted router in
    // `read_db_tests::test_advertised_v3_urls_resolve_against_real_router`.

    // -----------------------------------------------------------------------
    // build_flatcontainer_versions_json
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_flatcontainer_versions_json_basic() {
        let versions = vec![
            "1.0.0".to_string(),
            "2.0.0".to_string(),
            "3.0.0".to_string(),
        ];
        let json = build_flatcontainer_versions_json(&versions);
        let arr = json["versions"].as_array().unwrap();
        assert_eq!(arr.len(), 3);
        assert_eq!(arr[0], "1.0.0");
        assert_eq!(arr[2], "3.0.0");
    }

    #[test]
    fn test_build_flatcontainer_versions_json_empty() {
        let versions: Vec<String> = vec![];
        let json = build_flatcontainer_versions_json(&versions);
        assert!(json["versions"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_build_flatcontainer_versions_json_single() {
        let versions = vec!["1.0.0-beta".to_string()];
        let json = build_flatcontainer_versions_json(&versions);
        let arr = json["versions"].as_array().unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0], "1.0.0-beta");
    }

    // -----------------------------------------------------------------------
    // build_nuget_artifact_path
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_nuget_artifact_path_basic() {
        assert_eq!(
            build_nuget_artifact_path("newtonsoft.json", "13.0.1"),
            "newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg"
        );
    }

    #[test]
    fn test_build_nuget_artifact_path_prerelease() {
        assert_eq!(
            build_nuget_artifact_path("mypackage", "1.0.0-beta.1"),
            "mypackage/1.0.0-beta.1/mypackage.1.0.0-beta.1.nupkg"
        );
    }

    #[test]
    fn test_build_nuget_artifact_path_traversal_rejected() {
        // GHSA-vcq6-8hxw-4q67: .nuspec id/version flow into the artifact path
        // with no validation. push_package now routes the composed path
        // through validate_artifact_path.
        for (id, version) in [("../evil", "1.0.0"), ("mypackage", "1.0/../../x")] {
            let path = build_nuget_artifact_path(id, version);
            assert!(
                crate::services::upload_service::validate_artifact_path(&path).is_err(),
                "composed path from {id:?}@{version:?} must be rejected"
            );
        }
        assert!(crate::services::upload_service::validate_artifact_path(
            &build_nuget_artifact_path("newtonsoft.json", "13.0.1")
        )
        .is_ok());
    }

    // -----------------------------------------------------------------------
    // build_nuget_push_metadata
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_nuget_push_metadata_basic() {
        let info = NuspecInfo {
            id: "TestPackage".to_string(),
            version: "2.0.0".to_string(),
            description: "A test package".to_string(),
            authors: "Author".to_string(),
            license: None,
            project_url: None,
            dependency_groups: Vec::new(),
        };
        let meta = build_nuget_push_metadata(&info);
        assert_eq!(meta["id"], "TestPackage");
        assert_eq!(meta["version"], "2.0.0");
        assert_eq!(meta["description"], "A test package");
        assert_eq!(meta["authors"], "Author");
        assert_eq!(meta["filename"], "testpackage.2.0.0.nupkg");
    }

    #[test]
    fn test_build_nuget_push_metadata_preserves_original_id() {
        let info = NuspecInfo {
            id: "Newtonsoft.Json".to_string(),
            version: "13.0.1".to_string(),
            description: "JSON framework".to_string(),
            authors: "James NK".to_string(),
            license: None,
            project_url: None,
            dependency_groups: Vec::new(),
        };
        let meta = build_nuget_push_metadata(&info);
        // id is preserved as-is (with original casing)
        assert_eq!(meta["id"], "Newtonsoft.Json");
        // filename is lowercased
        assert_eq!(meta["filename"], "newtonsoft.json.13.0.1.nupkg");
    }

    // #6647: the real Newtonsoft.Json manifest, groups without dependencies
    // included, is recorded group for group.
    #[test]
    fn nuspec_dependency_groups_reads_a_real_world_manifest_6647() {
        let groups = nuspec_dependency_groups(&crate::formats::nuget::real_world_nuspec());
        assert_eq!(groups.len(), 9);
        assert_eq!(
            groups[0].target_framework.as_deref(),
            Some(".NETFramework2.0")
        );
        assert!(groups[0].dependencies.is_empty());
        assert_eq!(
            groups[6].target_framework.as_deref(),
            Some(".NETStandard1.0")
        );
        assert_eq!(groups[6].dependencies.len(), 4);
        assert_eq!(groups[6].dependencies[0].id, "Microsoft.CSharp");
        assert_eq!(groups[6].dependencies[0].version.as_deref(), Some("4.3.0"));
    }

    #[test]
    fn nuspec_dependency_groups_reads_the_flat_form_and_no_dependencies_6647() {
        let flat = nuspec_dependency_groups(
            "<package><metadata><id>A</id><version>1.0.0</version><dependencies>\
             <dependency id=\"B\" version=\"1.0\" /><dependency id=\"C\" />\
             </dependencies></metadata></package>",
        );
        assert_eq!(flat.len(), 1);
        assert_eq!(flat[0].target_framework, None);
        assert_eq!(flat[0].dependencies.len(), 2);
        assert_eq!(flat[0].dependencies[1].version, None);
        assert!(nuspec_dependency_groups(
            "<package><metadata><id>A</id><version>1.0.0</version></metadata></package>"
        )
        .is_empty());
    }

    // #6647: a manifest the full nuspec model rejects (a capitalised boolean)
    // still yields its dependencies.
    #[test]
    fn nuspec_dependency_groups_ignores_the_rest_of_the_manifest_6647() {
        let xml = "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n\
             <package xmlns=\"http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd\">\
             <metadata><id>A</id><version>1.0.0</version>\
             <requireLicenseAcceptance>False</requireLicenseAcceptance>\
             <dependencies><group targetFramework=\"net8.0\">\
             <dependency id=\"B\" version=\"1.0\" /></group></dependencies>\
             </metadata></package>";
        assert!(crate::formats::nuget::NugetHandler::parse_nuspec(xml).is_err());
        let groups = nuspec_dependency_groups(xml);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].dependencies[0].id, "B");
    }

    #[test]
    fn nuget_dependency_range_follows_nuget_org_6647() {
        let range = |v: Option<&str>| nuget_dependency_range(v);
        assert_eq!(range(Some("4.3")).as_deref(), Some("[4.3.0, )"));
        assert_eq!(range(Some("1.0.0-Beta")).as_deref(), Some("[1.0.0-Beta, )"));
        assert_eq!(range(Some("[1.0,2.0)")).as_deref(), Some("[1.0.0, 2.0.0)"));
        assert_eq!(range(Some("(, 3.0-RC1]")).as_deref(), Some("(, 3.0.0-RC1]"));
        assert_eq!(range(Some("[1.2]")).as_deref(), Some("[1.2.0]"));
        assert_eq!(range(Some("(,)")).as_deref(), Some("(, )"));
        assert_eq!(range(None).as_deref(), Some("(, )"));
        assert_eq!(range(Some("  ")).as_deref(), Some("(, )"));
        for invalid in [
            "$version$",
            "[$version$, )",
            "[1.0, x)",
            "(1.0)",
            "[1.0",
            "1.0]",
        ] {
            assert_eq!(range(Some(invalid)), None, "{invalid}");
        }
    }

    // #6647: an invalid declared range is reported as any version.
    #[test]
    fn registration_dependency_groups_reports_an_invalid_range_as_any_6647() {
        let groups = vec![NuspecDependencyGroup {
            target_framework: None,
            dependencies: vec![NuspecDependency {
                id: "Templated".to_string(),
                version: Some("$version$".to_string()),
            }],
        }];
        let rendered = registration_dependency_groups(&groups, "http://ak/x#1.0.0", "http://ak");
        assert_eq!(rendered[0]["dependencies"][0]["range"], "(, )");
        assert!(rendered[0].get("targetFramework").is_none());
    }

    // -----------------------------------------------------------------------
    // build_nuget_search_pattern
    // -----------------------------------------------------------------------

    #[test]
    fn test_build_nuget_search_pattern_basic() {
        assert_eq!(build_nuget_search_pattern("json"), "%json%");
    }

    #[test]
    fn test_build_nuget_search_pattern_case_insensitive() {
        assert_eq!(build_nuget_search_pattern("Newton"), "%newton%");
    }

    #[test]
    fn test_build_nuget_search_pattern_empty() {
        assert_eq!(build_nuget_search_pattern(""), "%%");
    }

    #[test]
    fn test_build_nuget_search_pattern_with_dots() {
        assert_eq!(
            build_nuget_search_pattern("Newtonsoft.Json"),
            "%newtonsoft.json%"
        );
    }

    /// #3557. The `?q=` term is bound whole to `LOWER(a.name) LIKE $2`, so a
    /// `LIKE` metacharacter in the package search must match itself. The
    /// escape happens AFTER the lowercase so the escaping backslashes are
    /// added to the string the query actually matches.
    #[test]
    fn test_build_nuget_search_pattern_escapes_like_metacharacters_3557() {
        assert_eq!(build_nuget_search_pattern("100%"), r"%100\%%");
        assert_eq!(build_nuget_search_pattern("A_B"), r"%a\_b%");
        assert_eq!(build_nuget_search_pattern(r"A\B"), r"%a\\b%");
    }

    // -----------------------------------------------------------------------
    // is_prerelease_version
    // -----------------------------------------------------------------------

    #[test]
    fn test_is_prerelease_version_stable() {
        assert!(!is_prerelease_version("1.0.0"));
        assert!(!is_prerelease_version("13.0.1"));
        assert!(!is_prerelease_version("2.0.0"));
    }

    #[test]
    fn test_is_prerelease_version_prerelease() {
        assert!(is_prerelease_version("2.0.0-beta.1"));
        assert!(is_prerelease_version("1.0.0-rc1"));
        assert!(is_prerelease_version("3.1.0-alpha"));
    }

    // -----------------------------------------------------------------------
    // select_latest_version
    // -----------------------------------------------------------------------

    #[test]
    fn test_select_latest_version_excludes_prerelease_by_default() {
        // prerelease=false: the stable 1.0.0 wins over 2.0.0-beta.1, matching
        // the QA finding where prerelease=false wrongly returned 2.0.0-beta.1.
        let versions = vec!["1.0.0".to_string(), "2.0.0-beta.1".to_string()];
        assert_eq!(select_latest_version(&versions, false), "1.0.0");
    }

    #[test]
    fn test_select_latest_version_includes_prerelease_when_requested() {
        // prerelease=true: the highest overall version (the beta) wins.
        let versions = vec!["1.0.0".to_string(), "2.0.0-beta.1".to_string()];
        assert_eq!(select_latest_version(&versions, true), "2.0.0-beta.1");
    }

    #[test]
    fn test_select_latest_version_falls_back_to_prerelease_when_no_stable() {
        // Only a pre-release exists; even with prerelease=false it must be
        // surfaced rather than the "0.0.0" placeholder.
        let versions = vec!["1.0.0-alpha".to_string()];
        assert_eq!(select_latest_version(&versions, false), "1.0.0-alpha");
    }

    #[test]
    fn test_select_latest_version_highest_stable() {
        let versions = vec![
            "1.0.0".to_string(),
            "1.2.0".to_string(),
            "1.1.0".to_string(),
        ];
        assert_eq!(select_latest_version(&versions, false), "1.2.0");
    }

    #[test]
    fn test_select_latest_version_empty() {
        let versions: Vec<String> = vec![];
        assert_eq!(select_latest_version(&versions, false), "0.0.0");
        assert_eq!(select_latest_version(&versions, true), "0.0.0");
    }

    /// Warm-cache hit on the Remote arm: the `artifacts` row AND the blob are
    /// both present, so the handler serves the payload straight from storage and
    /// never touches the upstream (the `upstream_url` here does not resolve).
    ///
    /// Renamed from `..._routes_through_cached_or_refetch_helper`, which
    /// mis-described it: seeding the blob means the missing-blob repair closure is
    /// never invoked, so the old name claimed coverage the assertions did not
    /// have. The repair branch itself is covered by
    /// `test_flatcontainer_download_repairs_missing_blob_via_discovered_package_base`
    /// and `test_flatcontainer_download_repair_streams_body_above_metadata_cap`.
    #[tokio::test]
    async fn test_flatcontainer_download_remote_warm_cache_hit_served_from_storage() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };

        let nupkg_bytes: &[u8] = b"cached-nupkg-from-disk";
        let package_id = "newtonsoft.json";
        let package_id_lower = package_id.to_lowercase();
        let version = "13.0.1";
        let filename = format!("{}.{}.nupkg", package_id_lower, version);

        // Upstream URL only needs to parse; no network I/O is performed here.
        let upstream = "https://upstream.example.test".to_string();
        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), storage_path.as_str());
        let state = tdh::build_state_with_proxy(fx.pool.clone(), storage_path.as_str(), proxy);

        let repo_info = fx.repo_info("remote", Some(&upstream));

        // Seed storage and DB row. The handler looks up by name (lowercased)
        // and version, so the exact `path` inserted is unimportant here.
        let storage_key = format!("nuget/{}/{}/{}", package_id_lower, version, filename);
        let artifact_path = format!(
            "v3/flatcontainer/{}/{}/{}",
            package_id_lower, version, filename
        );

        tdh::seed_artifact(
            &state,
            &fx.pool,
            &repo_info,
            &storage_key,
            &artifact_path,
            &package_id_lower,
            version,
            "application/octet-stream",
            Bytes::from_static(nupkg_bytes),
            fx.user_id,
        )
        .await;

        // Call the handler directly via extractors.
        let result = super::flatcontainer_download(
            axum::extract::State(state.clone()),
            axum::Extension(tdh::admin_auth_ext()),
            axum::extract::Path((
                fx.repo_key.clone(),
                package_id_lower.clone(),
                version.to_string(),
                filename.clone(),
            )),
            Default::default(),
        )
        .await;

        // Cleanup first so a panic does not leave DB state behind.
        let cleanup_pool = fx.pool.clone();
        let cleanup_repo = fx.repo_id;
        let cleanup_user = fx.user_id;
        let cleanup_dir = fx.storage_dir.clone();
        let cleanup = || async move {
            tdh::cleanup(&cleanup_pool, cleanup_repo, cleanup_user).await;
            let _ = std::fs::remove_dir_all(&cleanup_dir);
        };

        let response = match result {
            Ok(r) => r,
            Err(r) => {
                let status = r.status();
                cleanup().await;
                panic!("flatcontainer_download Remote arm must serve cached payload, got {status}");
            }
        };

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(CONTENT_TYPE)
                .expect("Content-Type")
                .to_str()
                .unwrap(),
            "application/octet-stream",
        );
        assert_eq!(
            response
                .headers()
                .get(CONTENT_LENGTH)
                .expect("Content-Length")
                .to_str()
                .unwrap(),
            nupkg_bytes.len().to_string(),
        );
        assert_eq!(
            response
                .headers()
                .get("Content-Disposition")
                .expect("Content-Disposition")
                .to_str()
                .unwrap(),
            format!("attachment; filename=\"{}\"", filename),
        );

        let body_bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("read response body");
        assert_eq!(&body_bytes[..], nupkg_bytes);

        cleanup().await;
    }
}

// ---------------------------------------------------------------------------
// DB-backed router tests for the `push_package` paths added in
// fix/nuget-push-trailing-slash-and-package-index:
//
//   1. The route is registered both with and without a trailing slash so
//      `dotnet nuget push` (which appends a slash to the PackagePublish URL)
//      hits the same handler. Each variant is exercised end-to-end.
//   2. After a successful push, the handler calls
//      `PackageService::try_create_or_update_from_artifact` so the package
//      surfaces in the UI Packages tab. The description is folded from an
//      empty `<description/>` in the nuspec to `Option::None` so the
//      `packages.description` column is NULL rather than the empty string.
//
// These tests rely on `DATABASE_URL` being set (CI seeds + migrates a
// Postgres before running `cargo llvm-cov --lib`). They no-op cleanly
// in environments without Postgres.
// ---------------------------------------------------------------------------

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod push_db_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use std::io::Write;

    /// Build a minimal valid `.nupkg` (ZIP archive with a single `.nuspec`)
    /// using the given package id, version, and description. Mirrors the
    /// shape produced by `dotnet pack`. Authors is fixed since the new code
    /// path does not branch on it.
    fn build_nupkg(id: &str, version: &str, description: &str) -> Vec<u8> {
        let buf = Vec::new();
        let cursor = std::io::Cursor::new(buf);
        let mut zip = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file(format!("{}.nuspec", id), options).unwrap();
        let nuspec = format!(
            "<?xml version=\"1.0\"?>\n\
             <package>\n  <metadata>\n\
             <id>{}</id>\n\
             <version>{}</version>\n\
             <description>{}</description>\n\
             <authors>Test Author</authors>\n\
             </metadata>\n</package>",
            id, version, description
        );
        zip.write_all(nuspec.as_bytes()).unwrap();
        let cursor = zip.finish().unwrap();
        cursor.into_inner()
    }

    /// Send a PUT to `uri` carrying `nupkg_bytes` as a raw application/octet
    /// stream body (the raw-binary ingest branch, i.e. no multipart boundary).
    async fn put_nupkg(uri: String, nupkg_bytes: Vec<u8>) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("PUT")
            .uri(uri)
            .header("content-type", "application/octet-stream")
            .body(axum::body::Body::from(nupkg_bytes))
            .expect("build PUT request")
    }

    // -----------------------------------------------------------------------
    // Route registration: trailing slash and no trailing slash both
    // reach `push_package`. We confirm via end-to-end success (HTTP 201 or
    // similar 2xx) for each URL shape.
    // -----------------------------------------------------------------------

    /// #6383: the `nuget` document the feed is served from commits with the
    /// artifact row. The push used to write it after the commit and discard
    /// the result, so a failure there stored a package the feed never listed
    /// and its retry was refused with 409. Now the failure stores nothing and
    /// the retry is a clean push. The catalog row is written once (#6346).
    #[tokio::test]
    async fn push_metadata_commits_with_the_row_and_catalog_is_written_once_6383() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let id = format!("Fault6383x{}", uuid::Uuid::new_v4().simple());
        let fault = tdh::install_write_fault(&f.pool, "artifact_metadata", "metadata", &id).await;
        let app = f.router_with_auth(super::router());
        let req = put_nupkg(
            format!("/{}/api/v2/package", f.repo_key),
            build_nupkg(&id, "1.0.0", "fault 6383"),
        )
        .await;
        let (status, body) = tdh::send(app, req).await;
        fault.remove().await;
        let rows = |pool: sqlx::PgPool, repo_id: uuid::Uuid, name: String| async move {
            sqlx::query_scalar::<_, i64>(
                "SELECT COUNT(*) FROM artifacts \
                 WHERE repository_id = $1 AND LOWER(name) = LOWER($2) AND NOT is_deleted",
            )
            .bind(repo_id)
            .bind(name)
            .fetch_one(&pool)
            .await
            .expect("count rows")
        };
        assert!(
            !status.is_success(),
            "a push whose metadata write fails must not answer {status}: {:?}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            rows(f.pool.clone(), f.repo_id, id.clone()).await,
            0,
            "a push whose metadata write fails must store nothing"
        );

        let app = f.router_with_auth(super::router());
        let req = put_nupkg(
            format!("/{}/api/v2/package", f.repo_key),
            build_nupkg(&id, "1.0.0", "fault 6383"),
        )
        .await;
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "the retry is a clean push, got {status}: {:?}",
            String::from_utf8_lossy(&body)
        );
        let (metadata_rows, catalog_description): (i64, Option<String>) = sqlx::query_as(
            "SELECT (SELECT COUNT(*) FROM artifact_metadata m JOIN artifacts a ON a.id = m.artifact_id \
                      WHERE a.repository_id = $1 AND LOWER(a.name) = LOWER($2) AND m.format = 'nuget'), \
                    (SELECT description FROM packages WHERE repository_id = $1 AND name = $2)",
        )
        .bind(f.repo_id)
        .bind(&id)
        .fetch_one(&f.pool)
        .await
        .expect("read metadata and catalog");
        assert_eq!(metadata_rows, 1, "the pushed package has its metadata");
        assert_eq!(catalog_description.as_deref(), Some("fault 6383"));
        let catalog_rows: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM packages WHERE repository_id = $1 AND LOWER(name) = LOWER($2)",
        )
        .bind(f.repo_id)
        .bind(&id)
        .fetch_one(&f.pool)
        .await
        .expect("count catalog rows");
        assert_eq!(catalog_rows, 1, "one catalog row, in the .nuspec casing");

        f.teardown().await;
    }

    #[tokio::test]
    async fn push_package_route_accepts_no_trailing_slash() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let pkg = build_nupkg("RouteNoSlashPkg", "1.0.0", "no-slash route");
        let app = f.router_with_auth(super::router());
        let req = put_nupkg(format!("/{}/api/v2/package", f.repo_key), pkg).await;
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "expected 2xx for /api/v2/package, got {}: {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        // Verify the artifact landed in the DB.
        let exists: Option<(uuid::Uuid,)> = sqlx::query_as(
            "SELECT id FROM artifacts \
             WHERE repository_id = $1 AND LOWER(name) = $2 AND version = $3",
        )
        .bind(f.repo_id)
        .bind("routenoslashpkg")
        .bind("1.0.0")
        .fetch_optional(&f.pool)
        .await
        .expect("query artifact");
        assert!(exists.is_some(), "artifact row must exist after push");

        f.teardown().await;
    }

    #[tokio::test]
    async fn push_package_route_accepts_trailing_slash() {
        // The bug this PR fixes: `dotnet nuget push` appends a trailing
        // slash to the PackagePublish/2.0.0 URL from the v3 index. Before
        // the fix, this returned 405/404. After the fix the route maps to
        // `push_package` and the push succeeds end-to-end.
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let pkg = build_nupkg("RouteWithSlashPkg", "2.0.0", "trailing-slash route");
        let app = f.router_with_auth(super::router());
        let req = put_nupkg(format!("/{}/api/v2/package/", f.repo_key), pkg).await;
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "expected 2xx for /api/v2/package/ (with slash), got {}: {:?}",
            status,
            String::from_utf8_lossy(&body[..])
        );

        let exists: Option<(uuid::Uuid,)> = sqlx::query_as(
            "SELECT id FROM artifacts \
             WHERE repository_id = $1 AND LOWER(name) = $2 AND version = $3",
        )
        .bind(f.repo_id)
        .bind("routewithslashpkg")
        .bind("2.0.0")
        .fetch_optional(&f.pool)
        .await
        .expect("query artifact");
        assert!(
            exists.is_some(),
            "trailing-slash push must create the artifact row"
        );

        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // Packages-index population: `try_create_or_update_from_artifact` runs
    // on every successful push and the description-folding branch must map
    // a non-empty `<description>` to `Some(...)` (persisted) and an empty
    // one to `None` (NULL column).
    // -----------------------------------------------------------------------

    /// #4792: a NuGet push to a hosted repository queues a push sync task for
    /// a subscribed push peer, and a push that arrives as peer replication is
    /// not fanned back out to the other peers. Fails on `main`: the handler
    /// passed `true` unconditionally, so the replicated push queued too.
    #[tokio::test]
    async fn push_package_skips_queue_for_replication_4792() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let peer_id = tdh::subscribe_push_peer(&f.pool, f.repo_id, "nuget").await;

        let req = put_nupkg(
            format!("/{}/api/v2/package", f.repo_key),
            build_nupkg("ReplPkg", "1.0.0", "client push"),
        )
        .await;
        let (status, body) = tdh::send(f.router_with_auth(super::router()), req).await;
        assert!(
            status.is_success(),
            "client push must succeed: {status} {}",
            String::from_utf8_lossy(&body)
        );

        // A replicated push (as the sync worker sends it) stores the package
        // but must not queue another task.
        let mut req = put_nupkg(
            format!("/{}/api/v2/package", f.repo_key),
            build_nupkg("ReplPkg", "2.0.0", "replicated push"),
        )
        .await;
        req.headers_mut().insert(
            "x-artifact-keeper-replication",
            axum::http::HeaderValue::from_static("true"),
        );
        let (status, body) = tdh::send(f.router_with_auth(super::router()), req).await;
        assert!(
            status.is_success(),
            "replicated push must succeed: {status} {}",
            String::from_utf8_lossy(&body)
        );

        let queued = tdh::queued_push_paths_settled(
            &f.pool,
            peer_id,
            f.repo_id,
            "replpkg/1.0.0/replpkg.1.0.0.nupkg",
        )
        .await;
        tdh::delete_push_peer(&f.pool, peer_id).await;
        f.teardown().await;
        assert_eq!(
            queued,
            vec!["replpkg/1.0.0/replpkg.1.0.0.nupkg".to_string()],
            "only the client push queues a push task; the replicated one must not"
        );
    }

    #[tokio::test]
    async fn push_package_populates_packages_index_with_description() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let pkg = build_nupkg("IndexedPkg", "3.1.4", "an indexed package");
        let app = f.router_with_auth(super::router());
        let req = put_nupkg(format!("/{}/api/v2/package", f.repo_key), pkg).await;
        let (status, _) = tdh::send(app, req).await;
        assert!(status.is_success(), "push failed: {}", status);

        // The handler passes the original-case `nuspec.id` to
        // `PackageService::try_create_or_update_from_artifact`, so the
        // packages row is keyed by the original casing. (The artifacts row
        // uses the lowercased name from the duplicate-check path; the two
        // tables intentionally diverge for legacy reasons.)
        let row: Option<(String, String, Option<String>, Option<serde_json::Value>)> =
            sqlx::query_as(
                "SELECT name, version, description, metadata FROM packages \
                 WHERE repository_id = $1 AND name = $2",
            )
            .bind(f.repo_id)
            .bind("IndexedPkg")
            .fetch_optional(&f.pool)
            .await
            .expect("query packages");

        let (name, version, desc, meta) = row.expect("packages row must exist after push");
        assert_eq!(name, "IndexedPkg");
        assert_eq!(version, "3.1.4");
        assert_eq!(
            desc.as_deref(),
            Some("an indexed package"),
            "non-empty <description> must be persisted as Some(...)"
        );
        // The metadata JSON the handler passes is `{ "format": "nuget" }`.
        let meta = meta.expect("metadata must be set");
        assert_eq!(meta["format"], "nuget");

        // package_versions should be populated too (UPSERT in the service).
        let version_count: (i64,) = sqlx::query_as(
            "SELECT COUNT(*)::bigint FROM package_versions pv \
             JOIN packages p ON p.id = pv.package_id \
             WHERE p.repository_id = $1 AND p.name = $2 AND pv.version = $3",
        )
        .bind(f.repo_id)
        .bind("IndexedPkg")
        .bind("3.1.4")
        .fetch_one(&f.pool)
        .await
        .expect("query package_versions");
        assert_eq!(
            version_count.0, 1,
            "exactly one package_versions row expected after a single push"
        );

        f.teardown().await;
    }

    #[tokio::test]
    async fn push_package_registers_one_catalog_row_per_package_id() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let pkg = build_nupkg("FiscalTapeParser.Xml", "1.2.3", "a mixed-case id");
        let app = f.router_with_auth(super::router());
        let req = put_nupkg(format!("/{}/api/v2/package", f.repo_key), pkg).await;
        let (status, _) = tdh::send(app, req).await;
        assert!(status.is_success(), "push failed: {}", status);

        let names: Vec<String> =
            sqlx::query_scalar("SELECT name FROM packages WHERE repository_id = $1 ORDER BY name")
                .bind(f.repo_id)
                .fetch_all(&f.pool)
                .await
                .expect("query packages");
        f.teardown().await;

        assert_eq!(names, vec!["FiscalTapeParser.Xml".to_string()]);
    }

    #[tokio::test]
    async fn push_package_reuses_the_catalog_casing_an_earlier_push_registered() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let app = f.router_with_auth(super::router());

        // A NuGet id is case-insensitive, so a second push that spells it
        // differently is the SAME package and must land on the same row --
        // `packages` is `UNIQUE (repository_id, name)` over the raw text, so
        // taking the new spelling would open a twin (#3976).
        for (id, version) in [("CaseStable.Pkg", "1.0.0"), ("casestable.pkg", "2.0.0")] {
            let pkg = build_nupkg(id, version, "case-insensitive id");
            let req = put_nupkg(format!("/{}/api/v2/package", f.repo_key), pkg).await;
            let (status, _) = tdh::send(app.clone(), req).await;
            assert!(status.is_success(), "push of {id} failed: {status}");
        }

        let names: Vec<String> =
            sqlx::query_scalar("SELECT name FROM packages WHERE repository_id = $1 ORDER BY name")
                .bind(f.repo_id)
                .fetch_all(&f.pool)
                .await
                .expect("query packages");
        let versions: Vec<String> = sqlx::query_scalar(
            "SELECT pv.version FROM package_versions pv \
             JOIN packages p ON p.id = pv.package_id \
             WHERE p.repository_id = $1 ORDER BY pv.version",
        )
        .bind(f.repo_id)
        .fetch_all(&f.pool)
        .await
        .expect("query package_versions");
        f.teardown().await;

        assert_eq!(names, vec!["CaseStable.Pkg".to_string()]);
        assert_eq!(versions, vec!["1.0.0".to_string(), "2.0.0".to_string()]);
    }

    /// Push each `(id, version)` to the fixture repo, in order.
    async fn push_all(app: &axum::Router, repo_key: &str, pushes: &[(&str, &str)]) {
        for (id, version) in pushes {
            let pkg = build_nupkg(id, version, "authored casing");
            let req = put_nupkg(format!("/{repo_key}/api/v2/package"), pkg).await;
            let (status, _) = tdh::send(app.clone(), req).await;
            assert!(
                status.is_success(),
                "push of {id} {version} failed: {status}"
            );
        }
    }

    async fn get_text(app: &axum::Router, uri: String) -> String {
        let req = axum::http::Request::builder()
            .method("GET")
            .uri(uri.clone())
            .body(axum::body::Body::empty())
            .expect("build GET request");
        let (status, body) = tdh::send(app.clone(), req).await;
        assert_eq!(status, axum::http::StatusCode::OK, "GET {uri}");
        String::from_utf8_lossy(&body).to_string()
    }

    /// Every id `Some.Package.Id` is reported under -- V3 search,
    /// registration and autocomplete, and each V2 feed shape -- must be
    /// `expected`, with `versions` live versions, `latest` the newest (#3835).
    /// V3 URLs stay lowercased; the V2 entry URLs carry the reported id, as
    /// nuget.org's V2 feed does.
    async fn assert_every_reported_id(
        app: &axum::Router,
        repo_key: &str,
        expected: &str,
        versions: usize,
        latest: &str,
    ) {
        let text = |uri: String| get_text(app, uri);
        let json = |body: String| -> serde_json::Value {
            serde_json::from_str(&body).expect("response is JSON")
        };
        let search = json(text(format!("/{repo_key}/v3/search?q=some.package")).await);
        assert_eq!(search["totalHits"], 1, "one package: {search}");
        let hit = &search["data"][0];
        assert_eq!(hit["id"], expected, "search id: {search}");
        assert!(
            hit["registration"]
                .as_str()
                .unwrap()
                .ends_with("/v3/registration/some.package.id/index.json"),
            "V3 URLs stay lowercased: {search}"
        );

        let registration = json(
            text(format!(
                "/{repo_key}/v3/registration/SOME.PACKAGE.ID/index.json"
            ))
            .await,
        );
        let leaves = registration["items"][0]["items"]
            .as_array()
            .expect("inline registration leaves");
        assert_eq!(leaves.len(), versions, "{registration}");
        for leaf in leaves {
            assert_eq!(leaf["catalogEntry"]["id"], expected, "{registration}");
            assert!(leaf["packageContent"]
                .as_str()
                .unwrap()
                .contains("/v3/flatcontainer/some.package.id/"));
        }

        let autocomplete = json(text(format!("/{repo_key}/v3/autocomplete?q=some")).await);
        assert_eq!(autocomplete["data"], serde_json::json!([expected]));

        for (query, count) in [
            (
                "FindPackagesById()?id='some.package.id'".to_string(),
                versions,
            ),
            (
                format!("Packages(Id='some.package.id',Version='{latest}')"),
                1,
            ),
            ("Packages()".to_string(), versions),
            ("Search()?searchTerm='some'".to_string(), versions),
        ] {
            let feed = text(format!("/{repo_key}/v2/{query}")).await;
            let ids: Vec<&str> = feed
                .split("<d:Id>")
                .skip(1)
                .filter_map(|rest| rest.split("</d:Id>").next())
                .collect();
            assert_eq!(ids.len(), count, "V2 {query}: {feed}");
            assert!(ids.iter().all(|id| *id == expected), "V2 {query}: {feed}");
            assert_eq!(
                feed.matches(&format!("/Packages(Id='{expected}',")).count(),
                count,
                "V2 entry <id> URLs: {feed}"
            );
            assert_eq!(
                feed.matches(&format!("/package/{expected}/")).count(),
                count,
                "V2 <content src> URLs: {feed}"
            );
        }
    }

    #[tokio::test]
    async fn push_package_serves_the_authored_id_casing_through_v3() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let app = f.router_with_auth(super::router());
        // The second push spells the id differently; the id is reported as
        // the first push declared it, from the catalog row (#3835, #3976).
        push_all(
            &app,
            &f.repo_key,
            &[("Some.Package.Id", "1.0.0"), ("SOME.package.ID", "2.0.0")],
        )
        .await;
        assert_every_reported_id(&app, &f.repo_key, "Some.Package.Id", 2, "2.0.0").await;
        let catalog: Vec<String> =
            sqlx::query_scalar("SELECT name FROM packages WHERE repository_id = $1")
                .bind(f.repo_id)
                .fetch_all(&f.pool)
                .await
                .expect("query packages");
        f.teardown().await;

        assert_eq!(catalog, vec!["Some.Package.Id".to_string()]);
    }

    /// Deleting the versions the first push created does not hand the
    /// displayed casing to a later pusher: the id comes from the catalog row,
    /// which outlives the versions (#3835 review).
    #[tokio::test]
    async fn deleting_the_first_version_keeps_the_authored_casing() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let app = f.router_with_auth(super::router());
        push_all(
            &app,
            &f.repo_key,
            &[("Some.Package.Id", "1.0.0"), ("SOME.package.ID", "2.0.0")],
        )
        .await;
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true WHERE repository_id = $1 AND version = '1.0.0'",
        )
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .expect("delete 1.0.0");

        assert_every_reported_id(&app, &f.repo_key, "Some.Package.Id", 1, "2.0.0").await;
        f.teardown().await;
    }

    /// A version with no push metadata (the metadata write is best-effort)
    /// does not make registration disagree with search: every surface reads
    /// the one catalog row (#3835 review).
    #[tokio::test]
    async fn a_version_without_metadata_reports_the_same_id_everywhere() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let app = f.router_with_auth(super::router());
        push_all(
            &app,
            &f.repo_key,
            &[("Some.Package.Id", "1.0.0"), ("Some.Package.Id", "2.0.0")],
        )
        .await;
        sqlx::query(
            "DELETE FROM artifact_metadata WHERE artifact_id IN \
             (SELECT id FROM artifacts WHERE repository_id = $1 AND version = '1.0.0')",
        )
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .expect("drop 1.0.0 metadata");

        assert_every_reported_id(&app, &f.repo_key, "Some.Package.Id", 2, "2.0.0").await;
        f.teardown().await;
    }

    #[tokio::test]
    async fn push_multiple_versions_collapses_into_one_package_row() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let app = f.router_with_auth(super::router());

        let first = build_nupkg("MultiVersionPkg", "9.0.0", "first");
        let first_req = put_nupkg(format!("/{}/api/v2/package", f.repo_key), first).await;
        let (first_status, _) = tdh::send(app.clone(), first_req).await;
        assert!(
            first_status.is_success(),
            "first push failed: {}",
            first_status
        );

        let second = build_nupkg("MultiVersionPkg", "10.0.0", "second");
        let second_req = put_nupkg(format!("/{}/api/v2/package", f.repo_key), second).await;
        let (second_status, _) = tdh::send(app, second_req).await;
        assert!(
            second_status.is_success(),
            "second push failed: {}",
            second_status
        );

        let package_rows: (i64,) = sqlx::query_as(
            "SELECT COUNT(*)::bigint FROM packages WHERE repository_id = $1 AND name = $2",
        )
        .bind(f.repo_id)
        .bind("MultiVersionPkg")
        .fetch_one(&f.pool)
        .await
        .expect("query packages");
        assert_eq!(
            package_rows.0, 1,
            "multiple versions should collapse into a single packages row"
        );

        let package: (String,) =
            sqlx::query_as("SELECT version FROM packages WHERE repository_id = $1 AND name = $2")
                .bind(f.repo_id)
                .bind("MultiVersionPkg")
                .fetch_one(&f.pool)
                .await
                .expect("query package version");
        assert_eq!(package.0, "10.0.0");

        let version_rows: (i64,) = sqlx::query_as(
            "SELECT COUNT(*)::bigint FROM package_versions pv \
             JOIN packages p ON p.id = pv.package_id \
             WHERE p.repository_id = $1 AND p.name = $2",
        )
        .bind(f.repo_id)
        .bind("MultiVersionPkg")
        .fetch_one(&f.pool)
        .await
        .expect("query package_versions");
        assert_eq!(version_rows.0, 2, "both versions should remain addressable");

        f.teardown().await;
    }

    #[tokio::test]
    async fn push_package_packages_index_empty_description_maps_to_null() {
        // Covers the `if nuspec.description.is_empty() { None } else
        // { Some(...) }` branch added in this PR: an empty <description/>
        // must land as NULL in the packages table rather than an empty
        // string.
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        let pkg = build_nupkg("NoDescPkg", "0.1.0", "");
        let app = f.router_with_auth(super::router());
        let req = put_nupkg(format!("/{}/api/v2/package", f.repo_key), pkg).await;
        let (status, _) = tdh::send(app, req).await;
        assert!(status.is_success(), "push failed: {}", status);

        let row: Option<(Option<String>,)> = sqlx::query_as(
            "SELECT description FROM packages \
             WHERE repository_id = $1 AND name = $2 AND version = $3",
        )
        .bind(f.repo_id)
        .bind("NoDescPkg")
        .bind("0.1.0")
        .fetch_optional(&f.pool)
        .await
        .expect("query packages");

        let (desc,) = row.expect("packages row must exist after push");
        assert!(
            desc.is_none(),
            "empty <description> must fold to NULL, got {:?}",
            desc
        );

        f.teardown().await;
    }
}

// ---------------------------------------------------------------------------
// DB-backed read-endpoint regression tests (#1778).
//
// These cover the QA findings that the search/registration/flatcontainer read
// endpoints:
//   * hardcoded an empty `description` in search results,
//   * ignored the `prerelease` flag,
//   * returned 404 instead of federating across virtual-repo members.
//
// They no-op cleanly when `DATABASE_URL` is unset.
// ---------------------------------------------------------------------------

#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test
// assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod read_db_tests {
    // Bring the handler + the #2775 proxy/rewrite helpers into scope for the
    // remote pull-through tests below.
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::to_bytes;
    use axum::http::StatusCode;
    use std::io::Write;
    use uuid::Uuid;

    /// Build a minimal valid `.nupkg` (ZIP with a single `.nuspec`).
    fn build_nupkg(id: &str, version: &str, description: &str) -> Vec<u8> {
        let buf = Vec::new();
        let cursor = std::io::Cursor::new(buf);
        let mut zip = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default();
        zip.start_file(format!("{}.nuspec", id), options).unwrap();
        let nuspec = format!(
            "<?xml version=\"1.0\"?>\n\
             <package>\n  <metadata>\n\
             <id>{}</id>\n\
             <version>{}</version>\n\
             <description>{}</description>\n\
             <authors>Test Author</authors>\n\
             </metadata>\n</package>",
            id, version, description
        );
        zip.write_all(nuspec.as_bytes()).unwrap();
        let cursor = zip.finish().unwrap();
        cursor.into_inner()
    }

    /// Push a package into the repo identified by `repo_key` via the handler.
    async fn push_pkg(
        f: &tdh::Fixture,
        repo_key: &str,
        id: &str,
        version: &str,
        description: &str,
    ) {
        let app = f.router_with_auth(super::router());
        let req = tdh::put(
            format!("/{}/api/v2/package", repo_key),
            bytes::Bytes::from(build_nupkg(id, version, description)),
        );
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "push of {}.{} failed: {} {:?}",
            id,
            version,
            status,
            String::from_utf8_lossy(&body)
        );
    }

    /// GET a NuGet read endpoint anonymously (read paths require no auth).
    async fn get_json(f: &tdh::Fixture, uri: String) -> (StatusCode, serde_json::Value) {
        let app = f.router_anon(super::router());
        let (status, body) = tdh::send(app, tdh::get(uri)).await;
        let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    // Finding: search always returned a hardcoded empty `description`.
    #[tokio::test]
    async fn search_returns_package_description() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        push_pkg(
            &f,
            &f.repo_key,
            "Qa.DescPkg",
            "1.0.0",
            "a documented package",
        )
        .await;

        let (status, json) = get_json(&f, format!("/{}/v3/search?q=qa.descpkg", f.repo_key)).await;
        assert_eq!(status, StatusCode::OK);
        let data = json["data"].as_array().expect("data array");
        assert_eq!(data.len(), 1, "expected one hit; body={json}");
        assert_eq!(
            data[0]["description"], "a documented package",
            "search must surface the package description; body={json}"
        );

        f.teardown().await;
    }

    /// #5685: the download of a pushed package whose store is down answers
    /// `503` with `Retry-After`, and one whose store is full `507` without
    /// it, on both the V3 flat container (`flatcontainer_download`'s
    /// `get_stream` error arm) and the V2 package route (`v2_download`), with
    /// the fixed message and no backend text or storage-class marker. Both
    /// answered a hard-coded 500.
    #[tokio::test]
    async fn download_maps_storage_outage_and_full_without_echoing_the_error_5685() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        push_pkg(&f, &f.repo_key, "Qa.Outage5685", "1.0.0", "storage outage").await;

        for (message, want, expected) in [
            (
                tdh::minio_unreachable_error(),
                StatusCode::SERVICE_UNAVAILABLE,
                crate::error::STORAGE_UNAVAILABLE_MESSAGE,
            ),
            (
                tdh::minio_quota_exceeded_error(),
                StatusCode::INSUFFICIENT_STORAGE,
                crate::error::STORAGE_FULL_MESSAGE,
            ),
        ] {
            let state =
                tdh::route_repo_to_failing_storage(&f.pool, &f.state, f.repo_id, &message).await;
            for (label, uri) in [
                (
                    "V3 flatcontainer",
                    format!(
                        "/{}/v3/flatcontainer/qa.outage5685/1.0.0/qa.outage5685.1.0.0.nupkg",
                        f.repo_key
                    ),
                ),
                (
                    "V2 package",
                    format!("/{}/v2/package/Qa.Outage5685/1.0.0", f.repo_key),
                ),
            ] {
                let app = tdh::router_with_auth(
                    super::router(),
                    state.clone(),
                    tdh::make_auth(f.user_id, &f.username),
                );
                let (status, body, headers) = tdh::send_with_headers(app, tdh::get(uri)).await;
                assert_eq!(status, want, "{label}: {}", String::from_utf8_lossy(&body));
                assert_eq!(
                    headers.contains_key(axum::http::header::RETRY_AFTER),
                    want == StatusCode::SERVICE_UNAVAILABLE,
                    "{label}: Retry-After only on the 503"
                );
                tdh::assert_no_storage_backend_text(&format!("nuget {label}"), &body);
                assert_eq!(&body[..], expected.as_bytes(), "{label}: fixed message");
            }
        }
        f.teardown().await;
    }

    // Finding: the `prerelease` flag was parsed but ignored — search always
    // returned the highest version including pre-releases.
    #[tokio::test]
    async fn search_respects_prerelease_flag() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        push_pkg(&f, &f.repo_key, "Qa.PrerelPkg", "1.0.0", "stable").await;
        push_pkg(&f, &f.repo_key, "Qa.PrerelPkg", "2.0.0-beta.1", "beta").await;

        // prerelease=false → the stable 1.0.0 must win.
        let (status, json) = get_json(
            &f,
            format!("/{}/v3/search?q=qa.prerelpkg&prerelease=false", f.repo_key),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            json["data"][0]["version"], "1.0.0",
            "prerelease=false must surface the stable version; body={json}"
        );

        // prerelease=true → the higher pre-release wins.
        let (status, json) = get_json(
            &f,
            format!("/{}/v3/search?q=qa.prerelpkg&prerelease=true", f.repo_key),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            json["data"][0]["version"], "2.0.0-beta.1",
            "prerelease=true must surface the pre-release; body={json}"
        );

        f.teardown().await;
    }

    // A file uploaded at the repository root has no version, it made the
    // versions aggregate NULL and the whole search failed to decode (#6062)
    #[tokio::test]
    async fn search_skips_a_package_without_a_version() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        push_pkg(&f, &f.repo_key, "Qa.RootPkg", "1.0.0", "versioned").await;
        sqlx::query(
            "INSERT INTO artifacts ( \
                 repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, uploaded_by \
             ) VALUES ($1, $2, $2, NULL, 4, $3, 'application/octet-stream', $2, $4)",
        )
        .bind(f.repo_id)
        .bind("qa.rootonly.1.0.0.nupkg")
        .bind("seed-qa-rootonly")
        .bind(f.user_id)
        .execute(&f.pool)
        .await
        .expect("seed a root upload");

        let (status, json) = get_json(&f, format!("/{}/v3/search?q=qa.r", f.repo_key)).await;
        assert_eq!(status, StatusCode::OK, "body={json}");
        assert_eq!(json["totalHits"], 1, "body={json}");
        let data = json["data"].as_array().expect("data array");
        assert_eq!(data.len(), 1, "body={json}");
        assert_eq!(data[0]["version"], "1.0.0", "body={json}");

        f.teardown().await;
    }

    /// Create a virtual repo and link `member_id` as its sole member.
    async fn create_virtual_with_member(pool: &sqlx::PgPool, member_id: Uuid) -> (Uuid, String) {
        let (vid, vkey, _dir) = tdh::create_repo(pool, "virtual", "nuget").await;
        sqlx::query(
            "INSERT INTO virtual_repo_members (virtual_repo_id, member_repo_id, priority) \
             VALUES ($1, $2, 0)",
        )
        .bind(vid)
        .bind(member_id)
        .execute(pool)
        .await
        .expect("link virtual member");
        // The federation fixtures probe anonymously and the member walk is
        // caller-authorized since #3323; publish the member so the subject
        // stays the V2/V3 federation itself.
        tdh::publish_repo(pool, member_id).await;
        (vid, vkey)
    }

    async fn drop_virtual(pool: &sqlx::PgPool, vid: Uuid) {
        let _ = sqlx::query("DELETE FROM virtual_repo_members WHERE virtual_repo_id = $1")
            .bind(vid)
            .execute(pool)
            .await;
        let _ = sqlx::query("DELETE FROM repositories WHERE id = $1")
            .bind(vid)
            .execute(pool)
            .await;
    }

    // Findings: registration/index, flatcontainer/index, and search all
    // returned 404 / empty instead of federating across virtual members.
    #[tokio::test]
    async fn virtual_repo_federates_read_endpoints_over_local_member() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        // Seed a package into the local member.
        push_pkg(&f, &f.repo_key, "Qa.FedPkg", "1.0.0", "federated package").await;

        let (vid, vkey) = create_virtual_with_member(&f.pool, f.repo_id).await;

        // registration/index must federate to the member and return 200.
        let (status, json) = get_json(
            &f,
            format!("/{}/v3/registration/qa.fedpkg/index.json", vkey),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "virtual registration must federate; body={json}"
        );
        let items = json["items"][0]["items"].as_array().expect("items");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["catalogEntry"]["version"], "1.0.0");

        // flatcontainer/index must federate to the member and return 200.
        let (status, json) = get_json(
            &f,
            format!("/{}/v3/flatcontainer/qa.fedpkg/index.json", vkey),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::OK,
            "virtual flatcontainer must federate; body={json}"
        );
        assert_eq!(json["versions"][0], "1.0.0");

        // search must federate to the member and return the hit.
        let (status, json) = get_json(&f, format!("/{}/v3/search?q=qa.fed", vkey)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            json["totalHits"], 1,
            "virtual search must federate over members; body={json}"
        );
        // The id carries the member's `.nuspec` casing (#3835).
        assert_eq!(json["data"][0]["id"], "Qa.FedPkg");

        drop_virtual(&f.pool, vid).await;
        f.teardown().await;
    }

    // Finding (#2656): the registration leaf `@id` advertised
    // `/v3/registration/{id}/{version}.json`, a route the server never
    // registers, so a NuGet client that dereferences the leaf `@id` got a 404.
    // This test derives the request path FROM the emitted `@id` (not a
    // hard-coded literal) and asserts it resolves to a real served route.
    // Pre-fix the derived path is `.../{version}.json` → 404; post-fix it is
    // `.../index.json#{version}` (fragment stripped by the client) → 200.
    #[tokio::test]
    async fn registration_leaf_id_resolves_to_a_served_route() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        push_pkg(&f, &f.repo_key, "Qa.LeafPkg", "1.0.0", "leaf id package").await;

        // Fetch the registration index and pull out the inlined leaf `@id`.
        let (status, json) = get_json(
            &f,
            format!("/{}/v3/registration/qa.leafpkg/index.json", f.repo_key),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "registration index; body={json}");
        let leaf_id = json["items"][0]["items"][0]["@id"]
            .as_str()
            .expect("registration leaf @id")
            .to_string();

        // Turn the advertised absolute `@id` into a request path for the
        // handler router. `base` is `{base_url}/nuget/{repo_key}`; the test
        // router is mounted without the `/nuget` nest, and a client drops the
        // `#fragment` before issuing the GET.
        let from_nuget = &leaf_id[leaf_id
            .find("/nuget/")
            .expect("@id must be built off the /nuget base path")..];
        let path_no_fragment = from_nuget.split('#').next().unwrap();
        let served_path = path_no_fragment
            .strip_prefix("/nuget")
            .expect("path under /nuget")
            .to_string();

        // A GET against the exact advertised leaf path must be a real route.
        let (leaf_status, leaf_json) = get_json(&f, served_path.clone()).await;
        assert_eq!(
            leaf_status,
            StatusCode::OK,
            "leaf @id {leaf_id} must dereference to a served route (got {leaf_status} for {served_path}); body={leaf_json}"
        );

        f.teardown().await;
    }

    // -----------------------------------------------------------------------
    // #2775 — remote pull-through proxying (V3 discovery + V2 OData)
    // -----------------------------------------------------------------------

    #[test]
    fn test_nuget_service_index_url_normalizes() {
        assert_eq!(
            nuget_service_index_url("https://api.nuget.org/v3/index.json"),
            "https://api.nuget.org/v3/index.json"
        );
        assert_eq!(
            nuget_service_index_url("https://api.nuget.org/v3/index.json/"),
            "https://api.nuget.org/v3/index.json"
        );
        assert_eq!(
            nuget_service_index_url("https://api.nuget.org/v3"),
            "https://api.nuget.org/v3/index.json"
        );
    }

    #[test]
    fn test_parse_upstream_resources_prefers_semver2_and_keeps_legacy_fallback() {
        let mut index = serde_json::json!({
            "resources": [
                {"@id": "https://feed.example/legacy/", "@type": "RegistrationsBaseUrl"},
                {"@id": "https://feed.example/gzip/", "@type": "RegistrationsBaseUrl/3.4.0"},
                {"@id": "https://feed.example/semver2/", "@type": "RegistrationsBaseUrl/3.6.0"}
            ]
        });
        assert_eq!(
            parse_upstream_resources(&index)
                .registration_base
                .as_deref(),
            Some("https://feed.example/semver2")
        );

        index["resources"].as_array_mut().unwrap().pop();
        assert_eq!(
            parse_upstream_resources(&index)
                .registration_base
                .as_deref(),
            Some("https://feed.example/legacy")
        );
    }

    /// Search results may link to a registration base other than the preferred
    /// one, and one base can be a prefix of another (#7483).
    #[test]
    fn test_rewrite_v3_registration_rewrites_every_advertised_registration_base() {
        let resources = parse_upstream_resources(&serde_json::json!({
            "resources": [
                {"@id": "https://feed.example/reg/", "@type": "RegistrationsBaseUrl"},
                {"@id": "https://feed.example/reg-gz/", "@type": "RegistrationsBaseUrl/3.4.0"},
                {"@id": "https://feed.example/reg-gz-semver2/", "@type": "RegistrationsBaseUrl/3.6.0"},
                {"@id": "https://feed.example/flat/", "@type": "PackageBaseAddress/3.0.0"}
            ]
        }));
        for base in ["reg", "reg-gz", "reg-gz-semver2"] {
            let link = format!("https://feed.example/{base}/probe/index.json");
            assert_eq!(
                rewrite_v3_registration(&link, &resources, "https://ak.example", "myfeed"),
                "https://ak.example/nuget/myfeed/v3/registration/probe/index.json",
                "{link}"
            );
        }
    }

    #[test]
    fn test_registration_bases_are_distinct_and_bounded() {
        let resource = |n: usize| {
            serde_json::json!({
                "@id": format!("https://feed.example/{n}/"),
                "@type": "RegistrationsBaseUrl"
            })
        };
        assert_eq!(
            registration_bases(&[resource(1), resource(1), resource(2)]),
            ["https://feed.example/1", "https://feed.example/2"]
        );
        let many: Vec<_> = (0..100).map(resource).collect();
        assert_eq!(registration_bases(&many).len(), MAX_REGISTRATION_BASES);
    }

    #[test]
    fn test_parse_upstream_resources_picks_registration_and_package_bases() {
        // Real nuget.org advertises the bases at non-trivial paths under
        // versioned @types — a hard-coded `v3/flatcontainer` path never resolves.
        let index = serde_json::json!({
            "version": "3.0.0",
            "resources": [
                {"@id": "https://azuresearch-usnc.nuget.org/query", "@type": "SearchQueryService"},
                {"@id": "https://api.nuget.org/v3/registration5-gz-semver2/", "@type": "RegistrationsBaseUrl/3.6.0"},
                {"@id": "https://api.nuget.org/v3-flatcontainer/", "@type": "PackageBaseAddress/3.0.0"}
            ]
        });
        let r = parse_upstream_resources(&index);
        assert_eq!(
            r.registration_base.as_deref(),
            Some("https://api.nuget.org/v3/registration5-gz-semver2")
        );
        assert_eq!(
            r.package_base.as_deref(),
            Some("https://api.nuget.org/v3-flatcontainer")
        );
    }

    // #2925 — upstream credentials must stay pinned to the configured upstream
    // host. A discovered service-index resource base that names a foreign host
    // is refused by `guard_upstream_base`, so the repo's configured upstream
    // credentials are never sent to a host the service index chose.
    #[test]
    fn test_same_upstream_origin_matches_same_host() {
        // nuget.org: index.json and the discovered bases share host `api.nuget.org`.
        assert!(same_upstream_origin(
            "https://api.nuget.org/v3/index.json",
            "https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/index.json",
        ));
        // Host comparison is case-insensitive.
        assert!(same_upstream_origin(
            "https://API.NuGet.org/v3/index.json",
            "https://api.nuget.org/v3-flatcontainer/",
        ));
    }

    #[test]
    fn test_same_upstream_origin_rejects_foreign_host_and_downgrade() {
        // Foreign host named by a hostile service index → not the same origin.
        assert!(!same_upstream_origin(
            "https://api.nuget.org/v3/index.json",
            "https://attacker.example/v3-flatcontainer/",
        ));
        // Same registrable domain but different host is still a different origin.
        assert!(!same_upstream_origin(
            "https://api.nuget.org/v3/index.json",
            "https://evil.nuget.org.attacker.example/reg/",
        ));
        // http downgrade to the same host is rejected (443 != 80).
        assert!(!same_upstream_origin(
            "https://api.nuget.org/v3/index.json",
            "http://api.nuget.org/v3-flatcontainer/",
        ));
        // Different explicit port is a different origin.
        assert!(!same_upstream_origin(
            "https://api.nuget.org/v3/index.json",
            "https://api.nuget.org:8443/v3-flatcontainer/",
        ));
    }

    #[test]
    fn test_guard_upstream_base_refuses_offhost_resource() {
        // A service index that points the flat-container base at an attacker
        // host is refused before any credentialed fetch is issued.
        let upstream = "https://api.nuget.org/v3/index.json";
        let foreign = Some("https://attacker.example/flat".to_string());
        let err = guard_upstream_base(foreign.as_ref(), upstream, "PackageBaseAddress")
            .expect_err("off-host base must be refused");
        assert_eq!(err.status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn test_guard_upstream_base_accepts_same_host_resource() {
        // The legitimate same-host base is accepted and returned unchanged.
        let upstream = "https://api.nuget.org/v3/index.json";
        let same = Some("https://api.nuget.org/v3-flatcontainer".to_string());
        let base = guard_upstream_base(same.as_ref(), upstream, "PackageBaseAddress")
            .expect("same-host base must be accepted");
        assert_eq!(base, "https://api.nuget.org/v3-flatcontainer");
    }

    #[test]
    fn test_rewrite_v3_registration_points_urls_at_proxy() {
        let resources = NugetUpstreamResources {
            registration_base: Some(
                "https://api.nuget.org/v3/registration5-gz-semver2".to_string(),
            ),
            package_base: Some("https://api.nuget.org/v3-flatcontainer".to_string()),
            ..Default::default()
        };
        let upstream_doc = r#"{
            "@id":"https://api.nuget.org/v3/registration5-gz-semver2/newtonsoft.json/index.json",
            "packageContent":"https://api.nuget.org/v3-flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg"
        }"#;
        let out = rewrite_v3_registration(upstream_doc, &resources, "https://ak.example", "myfeed");
        assert!(
            out.contains(
                "https://ak.example/nuget/myfeed/v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg"
            ),
            "packageContent must be rewritten to the AK proxy: {out}"
        );
        assert!(out.contains(
            "https://ak.example/nuget/myfeed/v3/registration/newtonsoft.json/index.json"
        ));
        assert!(
            !out.contains("api.nuget.org"),
            "no upstream host may remain in the rewritten document: {out}"
        );
    }

    #[test]
    fn test_rewrite_v3_registration_keeps_links_distinct_with_overlapping_bases_7041() {
        for (reg, pkg) in [
            (
                "https://feed.example/v3/registration",
                "https://feed.example/v3",
            ),
            (
                "https://feed.example/v3",
                "https://feed.example/v3/flatcontainer",
            ),
            // A second replacement would rewrite the proxy URL itself.
            (
                "https://ak.example/nuget/registration",
                "https://ak.example/nuget",
            ),
        ] {
            let resources = NugetUpstreamResources {
                registration_base: Some(reg.into()),
                package_base: Some(pkg.into()),
                ..Default::default()
            };
            let doc = serde_json::json!({
                "items": [{"@id": format!("{reg}/probe/page/1.0/2.0.json")}],
                "packageContent": format!("{pkg}/probe/1.0/probe.1.0.nupkg")
            });
            let out: serde_json::Value = serde_json::from_str(&rewrite_v3_registration(
                &doc.to_string(),
                &resources,
                "https://ak.example",
                "myfeed",
            ))
            .unwrap();
            assert_eq!(
                out["items"][0]["@id"],
                "https://ak.example/nuget/myfeed/v3/registration/probe/page/1.0/2.0.json",
            );
            assert_eq!(
                out["packageContent"],
                "https://ak.example/nuget/myfeed/v3/flatcontainer/probe/1.0/probe.1.0.nupkg",
            );
        }
    }

    #[test]
    fn test_rewrite_v3_registration_points_a_registration_only_feeds_package_content_at_proxy() {
        // A feed with registrations but no `PackageBaseAddress` names each
        // package on its own download host. The registration AK serves must
        // send the client back through AK's flat container (#6645).
        let resources = NugetUpstreamResources {
            registration_base: Some(
                "https://gitlab.example/api/v4/projects/7/packages/nuget/metadata".to_string(),
            ),
            ..Default::default()
        };
        let download = "https://gitlab.example/api/v4/projects/7/packages/nuget/download";
        let upstream_doc = serde_json::json!({
            "@id": "https://gitlab.example/api/v4/projects/7/packages/nuget/metadata/demo.pkg/index.json",
            "items": [{
                "@id": "https://gitlab.example/api/v4/projects/7/packages/nuget/metadata/demo.pkg/page/1.json",
                "items": [{
                    "@id": "https://gitlab.example/api/v4/projects/7/packages/nuget/metadata/demo.pkg/2.0.0-Beta.json",
                    "catalogEntry": {
                        "id": "Demo.Pkg",
                        "version": "2.0.0-Beta+Build5",
                        "packageContent": format!("{download}/Demo.Pkg/2.0.0-Beta/demo.pkg.2.0.0-Beta.nupkg"),
                    },
                    "packageContent": format!("{download}/Demo.Pkg/2.0.0-Beta/demo.pkg.2.0.0-Beta.nupkg"),
                }]
            }]
        })
        .to_string();
        let out =
            rewrite_v3_registration(&upstream_doc, &resources, "https://ak.example", "myfeed");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        let leaf = &parsed["items"][0]["items"][0];
        let expected = "https://ak.example/nuget/myfeed/v3/flatcontainer/demo.pkg/2.0.0-beta/demo.pkg.2.0.0-beta.nupkg";
        assert_eq!(leaf["packageContent"], expected);
        assert_eq!(leaf["catalogEntry"]["packageContent"], expected);
        assert!(
            leaf["@id"].as_str().is_some_and(
                |url| url.starts_with("https://ak.example/nuget/myfeed/v3/registration/")
            ),
            "the leaf @id must stay on AK: {out}"
        );
        assert!(
            !out.contains("gitlab.example"),
            "no upstream host may remain in the rewritten document: {out}"
        );
    }

    #[test]
    fn test_odata_arg_parsing() {
        assert_eq!(
            odata_string_arg("id='Newtonsoft.Json'", "id").as_deref(),
            Some("Newtonsoft.Json")
        );
        let (id, ver) = parse_packages_key("Packages(Id='cake',Version='2.0.0')");
        assert_eq!(id.as_deref(), Some("cake"));
        assert_eq!(ver.as_deref(), Some("2.0.0"));
    }

    /// #3291: short OData cache segments must keep their exact historical
    /// shape so existing proxy-cache entries stay hits.
    #[test]
    fn test_bounded_cache_segment_short_input_unchanged() {
        let raw = "FindPackagesById()_id='Newtonsoft.Json'";
        assert_eq!(bounded_cache_segment(raw), sanitize_cache_segment(raw));
    }

    /// #3291: a large Chocolatey OData `$filter` query used to sanitize into
    /// a single >255-byte path component, which the filesystem backend
    /// rejects with `File name too long (os error 36)`; the sidecar write
    /// then failed on every request and the entry never cached. The bounded
    /// segment must fit within a 255-byte filesystem component.
    #[test]
    fn test_bounded_cache_segment_long_query_fits_filesystem_component() {
        let query = format!(
            "Packages()_$filter=((Id ne null) and substringof('7zip',tolower(Id))) or {}",
            "x".repeat(600)
        );
        let seg = bounded_cache_segment(&query);
        assert_eq!(seg.len(), MAX_CACHE_SEGMENT_BYTES);
        assert!(seg.len() < 255, "must fit a filesystem path component");
        // Still a valid single sanitized segment.
        assert!(seg
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')));
    }

    /// #3291: two long queries sharing a truncation-length prefix must not
    /// collide, and the bounding must be deterministic per input.
    #[test]
    fn test_bounded_cache_segment_disambiguates_shared_prefixes() {
        let prefix = "Packages()_".to_string() + &"a".repeat(400);
        let q1 = format!("{prefix}_skip=0");
        let q2 = format!("{prefix}_skip=30");
        assert_ne!(bounded_cache_segment(&q1), bounded_cache_segment(&q2));
        assert_eq!(bounded_cache_segment(&q1), bounded_cache_segment(&q1));
    }

    #[test]
    fn test_v2_next_link_decodes_xml_entities() {
        let xml = r#"<feed><link rel="next" href="https://feed.example/api/v2/FindPackagesById()?id='pkg'&amp;$skiptoken=page-2" /></feed>"#;
        assert_eq!(
            parse_v2_next_link(xml).as_deref(),
            Some("https://feed.example/api/v2/FindPackagesById()?id='pkg'&$skiptoken=page-2")
        );
    }

    /// Only the feed-level continuation counts; an entry's own `<link>`
    /// elements (edit links, and so on) never page the feed.
    #[test]
    fn test_v2_next_link_ignores_links_inside_entries() {
        let xml = r#"<feed><entry><link rel="next" href="https://feed.example/wrong" /></entry><link rel="self" href="https://feed.example/self" /><link rel="next" href="https://feed.example/right" /></feed>"#;
        assert_eq!(
            parse_v2_next_link(xml).as_deref(),
            Some("https://feed.example/right")
        );
        assert_eq!(parse_v2_next_link("<feed><entry/></feed>"), None);
    }

    #[test]
    fn test_resolve_v2_next_url_requires_the_configured_origin_and_scheme() {
        // `Url::join` percent-encodes the OData quotes; upstreams decode them.
        let resolved = resolve_v2_next_url(
            "https://feed.example/api/v2",
            "https://feed.example/api/v2/FindPackagesById()?id='pkg'",
            "FindPackagesById()?id='pkg'&$skiptoken=page-2",
        )
        .unwrap();
        assert_eq!(
            resolved,
            "https://feed.example/api/v2/FindPackagesById()?id=%27pkg%27&$skiptoken=page-2"
        );
        let pairs: Vec<(String, String)> = reqwest::Url::parse(&resolved)
            .unwrap()
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            pairs,
            [
                ("id".to_string(), "'pkg'".to_string()),
                ("$skiptoken".to_string(), "page-2".to_string()),
            ]
        );

        // Same host and port, other scheme: a downgrade is not followed.
        assert!(resolve_v2_next_url(
            "https://feed.example:443/api/v2",
            "https://feed.example:443/api/v2/FindPackagesById()?id='pkg'",
            "http://feed.example:443/api/v2/FindPackagesById()?id='pkg'&$skiptoken=page-2",
        )
        .is_err());
        assert!(resolve_v2_next_url(
            "https://feed.example/api/v2",
            "https://feed.example/api/v2/FindPackagesById()?id='pkg'",
            "https://other.example/api/v2/FindPackagesById()?id='pkg'&$skiptoken=page-2",
        )
        .is_err());
        assert!(resolve_v2_next_url(
            "https://feed.example/api/v2",
            "https://feed.example/api/v2/FindPackagesById()?id='pkg'",
            "https://feed.example:8443/api/v2/FindPackagesById()?$skiptoken=page-2",
        )
        .is_err());
        assert!(resolve_v2_next_url(
            "https://feed.example/api/v2",
            "https://feed.example/api/v2/FindPackagesById()?id='pkg'",
            "file:///etc/passwd",
        )
        .is_err());
    }

    #[test]
    fn test_v2_odata_top_limit_decodes_the_query_key() {
        assert_eq!(v2_odata_top_limit("Search()?%24top=37"), Some(37));
        assert_eq!(v2_odata_top_limit("Search()?%24top=37&$skip=4"), Some(37));
        assert_eq!(v2_odata_top_limit("FindPackagesById()?id='pkg'"), None);
        assert_eq!(v2_odata_top_limit("Search()?%24top=0"), Some(0));
    }

    #[test]
    fn test_v2_continuation_cache_path_hashes_the_full_url() {
        let first =
            v2_continuation_cache_path("https://feed.example/api/v2/FindPackagesById()?token=a/b");
        let second =
            v2_continuation_cache_path("https://feed.example/api/v2/FindPackagesById()?token=a?b");
        assert_ne!(first, second);
        assert!(first.starts_with("v2/continuation/"));
        assert!(first.len() < 255);
    }

    #[test]
    fn test_rewrite_v2_odata_rebinds_feed_base_to_proxy() {
        let body = r#"<feed xml:base="https://community.chocolatey.org/api/v2/"><entry><id>https://community.chocolatey.org/api/v2/Packages(Id='git',Version='2.0')</id><content type="application/zip" src="https://community.chocolatey.org/api/v2/package/git/2.0"/></entry></feed>"#;
        let out = rewrite_v2_odata(
            body,
            "https://community.chocolatey.org/api/v2/",
            "https://ak.example/nuget/choco/v2",
        );
        assert!(
            out.contains(r#"src="https://ak.example/nuget/choco/v2/package/git/2.0""#),
            "download link must be rewritten to the AK proxy: {out}"
        );
        assert!(
            !out.contains("community.chocolatey.org"),
            "no upstream host may remain: {out}"
        );
    }

    #[test]
    fn test_build_v2_feed_download_links_point_at_proxy() {
        let entries = vec![V2Entry {
            id: "Cake".to_string(),
            version: "2.0.0".to_string(),
            authors: "Cake".to_string(),
            description: "desc".to_string(),
            hash_sha256_b64: Some("abc==".to_string()),
            size: 42,
        }];
        let feed = build_v2_feed("https://ak.example/nuget/choco/v2", &entries);
        assert!(
            feed.contains(r#"src="https://ak.example/nuget/choco/v2/package/Cake/2.0.0""#),
            "{feed}"
        );
        assert!(feed.contains("<d:Version>2.0.0</d:Version>"));
    }

    // -----------------------------------------------------------------------
    // #4122: a V2 upstream translated onto the V3 surface
    // -----------------------------------------------------------------------

    /// Only a definitive signal downgrades an upstream to V2: a body that is
    /// not JSON, or one advertising neither V3 base.
    #[test]
    fn upstream_protocol_reads_v3_only_from_an_advertised_base() {
        let v3 = serde_json::json!({
            "version": "3.0.0",
            "resources": [
                {"@id": "https://feed.example/flat/", "@type": "PackageBaseAddress/3.0.0"},
            ],
        })
        .to_string();
        assert!(matches!(
            upstream_protocol_from_index(v3.as_bytes(), "https://feed.example/v3/index.json"),
            UpstreamProtocol::V3(_)
        ));

        // An OData feed: XML, not JSON.
        assert!(matches!(
            upstream_protocol_from_index(b"<feed/>", "https://choco.example/api/v2"),
            UpstreamProtocol::V2 { .. }
        ));
        // JSON, but no V3 resource of interest.
        let bare = serde_json::json!({ "version": "3.0.0", "resources": [] }).to_string();
        assert!(matches!(
            upstream_protocol_from_index(bare.as_bytes(), "https://feed.example/api/v2"),
            UpstreamProtocol::V2 { .. }
        ));
    }

    #[test]
    fn v2_feed_base_drops_a_trailing_index_json() {
        assert_eq!(
            v2_feed_base("https://choco.example/api/v2/"),
            "https://choco.example/api/v2"
        );
        assert_eq!(
            v2_feed_base("https://choco.example/api/v2/index.json"),
            "https://choco.example/api/v2"
        );
    }

    /// Only `{id}/{version}/{file}` maps to a V2 package object; a version list
    /// has no equivalent and is synthesized instead.
    #[test]
    fn flatcontainer_sub_path_splits_only_a_package_coordinate() {
        assert_eq!(
            split_flatcontainer_sub_path("pkg/1.0.0/pkg.1.0.0.nupkg"),
            Some(("pkg", "1.0.0", "pkg.1.0.0.nupkg"))
        );
        assert_eq!(split_flatcontainer_sub_path("pkg/index.json"), None);
        assert_eq!(split_flatcontainer_sub_path("pkg/1.0.0/a/b"), None);
        assert_eq!(split_flatcontainer_sub_path("pkg//file"), None);
    }

    /// The OData entry shape both `FindPackagesById()` and `Search()` return,
    /// with the `d:`/`m:` prefixes a real feed uses.
    #[test]
    fn v2_feed_entries_parse_id_version_and_description() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">
  <entry>
    <title type="text">Newtonsoft.Json</title>
    <m:properties>
      <d:Id>Newtonsoft.Json</d:Id>
      <d:Version>13.0.1</d:Version>
      <d:Description>Json.NET</d:Description>
      <d:Authors>James</d:Authors>
      <d:PackageSize>700</d:PackageSize>
    </m:properties>
  </entry>
  <entry>
    <title type="text">Newtonsoft.Json</title>
    <m:properties><d:Version>12.0.3</d:Version></m:properties>
  </entry>
  <entry><title type="text">NoVersion</title></entry>
</feed>"#;
        let entries = parse_v2_feed_entries(xml);
        assert_eq!(entries.len(), 2, "an entry without a version is dropped");
        assert_eq!(entries[0].id, "Newtonsoft.Json");
        assert_eq!(entries[0].version, "13.0.1");
        assert_eq!(entries[0].description, "Json.NET");
        assert_eq!(entries[0].authors, "James");
        assert_eq!(entries[0].size, 700);
        assert_eq!(entries[1].version, "12.0.3");
    }

    /// quick-xml reports entity and character references as their own
    /// `GeneralRef` events and CDATA as its own `CData` event, so a value like
    /// `Fish &amp; chips` arrives as several fragments. The parser must
    /// reassemble them rather than letting the last fragment overwrite the
    /// field (#4816).
    #[test]
    fn v2_feed_entries_reassemble_entity_references_and_cdata() {
        let xml = r#"<feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">
  <entry>
    <title type="text">DtfXml.Pkg</title>
    <m:properties>
      <d:Id>DtfXml.Pkg</d:Id><d:Version>1.0.0</d:Version>
      <d:Authors>Ren&#233;e &amp; J&#xF6;rg</d:Authors>
      <d:Description>Fish &amp; chips &lt;b&gt;caf&#233;&lt;/b&gt; <![CDATA[über &amp; out]]></d:Description>
    </m:properties>
  </entry>
</feed>"#;
        let entries = parse_v2_feed_entries(xml);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].authors, "Renée & Jörg");
        assert_eq!(
            entries[0].description,
            "Fish & chips <b>café</b> über &amp; out"
        );
    }

    /// The exact upstream body the DTF `deps-1.12.0-controls` tier serves
    /// (#4816): literal non-ASCII next to named and hex character references.
    #[test]
    fn v2_feed_entries_keep_text_around_references_in_the_dtf_payload() {
        let xml = concat!(
            "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>",
            r#"<feed xml:base="http://up/" xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">"#,
            r#"<title type="text">Packages</title>"#,
            r#"<entry><id>http://up/Packages(Id='DtfXml.Pkg',Version='1.0.0')</id><title type="text">DtfXml.Pkg</title>"#,
            r#"<content type="application/zip" src="http://up/package/DtfXml.Pkg/1.0.0"/><m:properties>"#,
            r#"<d:Id>DtfXml.Pkg</d:Id><d:Version>1.0.0</d:Version>"#,
            r#"<d:Authors>Renée &amp; J&#xF6;rg</d:Authors>"#,
            r#"<d:Description>Fish &amp; chips &lt;b&gt;caf&#233;&lt;/b&gt; über</d:Description>"#,
            r#"<d:PackageHash>AAAA</d:PackageHash><d:PackageSize>1234</d:PackageSize></m:properties></entry>"#,
            "</feed>"
        );
        let entries = parse_v2_feed_entries(xml);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "DtfXml.Pkg");
        assert_eq!(entries[0].version, "1.0.0");
        assert_eq!(entries[0].authors, "Renée & Jörg");
        assert_eq!(entries[0].description, "Fish & chips <b>café</b> über");
        assert_eq!(entries[0].hash_sha256_b64.as_deref(), Some("AAAA"));
        assert_eq!(entries[0].size, 1234);
    }

    /// Every field the reader consumes is reassembled the same way, including
    /// `<title>`, `<d:Id>`, `<d:Version>`, `<d:PackageHash>` and
    /// `<d:PackageSize>`, and a comment inside a value does not drop the text
    /// before it (#4816).
    #[test]
    fn v2_feed_entries_reassemble_every_consumed_field() {
        let xml = r#"<feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">
  <entry>
    <title type="text">A&amp;B.Title</title>
    <m:properties>
      <d:Version>1.0.0-rc&#46;1</d:Version>
      <d:PackageHash>ab<![CDATA[c+/]]>d&#61;</d:PackageHash>
      <d:PackageSize>1<!-- c -->2&#51;</d:PackageSize>
      <d:Authors>Ann<!-- note -->, Bob</d:Authors>
    </m:properties>
  </entry>
  <entry>
    <title type="text">Ignored</title>
    <m:properties><d:Id>Q&apos;s&#x2E;Pkg</d:Id><d:Version>2.0.0</d:Version></m:properties>
  </entry>
</feed>"#;
        let entries = parse_v2_feed_entries(xml);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].id, "A&B.Title");
        assert_eq!(entries[0].version, "1.0.0-rc.1");
        assert_eq!(entries[0].hash_sha256_b64.as_deref(), Some("abc+/d="));
        assert_eq!(entries[0].size, 123);
        assert_eq!(entries[0].authors, "Ann, Bob");
        assert_eq!(entries[1].id, "Q's.Pkg");
        assert_eq!(entries[1].version, "2.0.0");
    }

    /// A truncated document keeps the entries already read.
    #[test]
    fn v2_feed_entries_tolerate_a_truncated_document() {
        let xml = "<feed><entry><title>A</title><m:properties><d:Version>1.0.0</d:Version>\
                   </m:properties></entry><entry><title>B</title>";
        let entries = parse_v2_feed_entries(xml);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].id, "A");
    }

    #[test]
    fn registration_from_v2_entries_points_every_url_at_ak() {
        let entries = vec![V2Entry {
            id: "Pkg".to_string(),
            version: "1.2.3".to_string(),
            authors: "a".to_string(),
            description: "d".to_string(),
            hash_sha256_b64: None,
            size: 1,
        }];
        let document = registration_from_v2_entries(&entries, "pkg", "https://ak.example", "choco");
        let leaf = &document["items"][0]["items"][0];
        assert_eq!(leaf["catalogEntry"]["version"], "1.2.3");
        assert_eq!(
            leaf["packageContent"],
            "https://ak.example/nuget/choco/v3/flatcontainer/pkg/1.2.3/pkg.1.2.3.nupkg"
        );
        assert_eq!(document["items"][0]["lower"], "1.2.3");
        assert_eq!(document["items"][0]["upper"], "1.2.3");
    }

    /// One search result per id, carrying its highest version — and a
    /// pre-release only wins when the client asked for one.
    #[test]
    fn search_from_v2_entries_groups_by_id_and_picks_the_latest() {
        let entry = |version: &str| V2Entry {
            id: "Pkg".to_string(),
            version: version.to_string(),
            authors: String::new(),
            description: "d".to_string(),
            hash_sha256_b64: None,
            size: 1,
        };
        let entries = vec![entry("1.0.0"), entry("2.0.0-beta"), entry("1.5.0")];
        let stable = search_from_v2_entries(&entries, "https://ak.example", "choco", false);
        assert_eq!(stable["totalHits"], 1);
        assert_eq!(stable["data"][0]["version"], "1.5.0");
        let prerelease = search_from_v2_entries(&entries, "https://ak.example", "choco", true);
        assert_eq!(prerelease["data"][0]["version"], "2.0.0-beta");
    }

    // Mount an upstream V3 service index at `/v3/index.json` advertising the
    // registration/flat bases under `/reg/` and `/flat/` on the mock server,
    // plus (optionally) a `SearchQueryService` at `search_base` — which may be
    // on a different origin, as nuget.org's azuresearch-* is (#3130).
    async fn mount_v3_index_with(upstream: &wiremock::MockServer, search_base: Option<&str>) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let mut resources = vec![
            serde_json::json!({"@id": format!("{}/reg/", upstream.uri()), "@type": "RegistrationsBaseUrl"}),
            serde_json::json!({"@id": format!("{}/flat/", upstream.uri()), "@type": "PackageBaseAddress/3.0.0"}),
        ];
        if let Some(search) = search_base {
            resources
                .push(serde_json::json!({"@id": search, "@type": "SearchQueryService/3.0.0-rc"}));
        }
        let index = serde_json::json!({"version": "3.0.0", "resources": resources});
        Mock::given(method("GET"))
            .and(path("/v3/index.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(serde_json::to_string(&index).unwrap()),
            )
            .mount(upstream)
            .await;
    }

    async fn mount_v3_index(upstream: &wiremock::MockServer) {
        mount_v3_index_with(upstream, None).await;
    }

    /// Mount a `/query` search endpoint returning one upstream-hosted result.
    async fn mount_search_endpoint(server: &wiremock::MockServer, reg_base: &str) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};
        let payload = serde_json::json!({
            "totalHits": 1,
            "data": [{
                "id": "Newtonsoft.Json",
                "version": "13.0.1",
                "registration": format!("{}/newtonsoft.json/index.json", reg_base)
            }]
        });
        Mock::given(method("GET"))
            .and(path("/query"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(serde_json::to_string(&payload).unwrap()),
            )
            .mount(server)
            .await;
    }

    /// Configure bearer upstream credentials + `upstream_url` on the fixture
    /// repo, run a `q=newtonsoft` search through the real handler, and return
    /// the parsed response JSON.
    async fn run_search_against(
        fx: &tdh::Fixture,
        index_host: &wiremock::MockServer,
    ) -> serde_json::Value {
        let creds = crate::services::upstream_auth::build_credentials_json(
            &crate::services::upstream_auth::UpstreamAuthType::Bearer {
                token: "sekret-token".to_string(),
            },
        );
        crate::services::upstream_auth::save_upstream_auth(&fx.pool, fx.repo_id, "bearer", &creds)
            .await
            .expect("save upstream auth");
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", index_host.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);

        let resp = super::search_packages(
            axum::extract::State(state),
            axum::Extension(None),
            axum::extract::Path(fx.repo_key.clone()),
            axum::extract::Query(SearchQuery {
                q: Some("newtonsoft".to_string()),
                skip: None,
                take: None,
                prerelease: None,
            }),
            crate::api::extractors::RequestBaseUrl("https://ak.example".to_string()),
        )
        .await
        .expect("remote search must succeed");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice(&body).expect("search response is JSON")
    }

    /// Same-origin `SearchQueryService`: the search fetch must carry the
    /// repo's configured upstream credentials, exactly like every other
    /// same-origin discovered-resource fetch (#3130).
    #[tokio::test]
    async fn test_remote_v3_search_same_origin_fetches_with_credentials() {
        use wiremock::MockServer;
        // `save_upstream_auth` encrypts via `encryption_key()`; skip when no
        // key env is configured (same guard as the upstream_auth DB tests).
        if std::env::var("JWT_SECRET").is_err() && std::env::var("SSO_ENCRYPTION_KEY").is_err() {
            return;
        }
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let search_base = format!("{}/query", upstream.uri());
        mount_v3_index_with(&upstream, Some(&search_base)).await;
        mount_search_endpoint(&upstream, &format!("{}/reg", upstream.uri())).await;

        let json = run_search_against(&fx, &upstream).await;

        let reqs = upstream.received_requests().await.expect("recorded");
        let auth = reqs
            .iter()
            .find(|r| r.url.path() == "/query")
            .expect("upstream search endpoint must be queried")
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        fx.teardown().await;

        assert_eq!(json["data"][0]["id"], "Newtonsoft.Json");
        assert_eq!(
            auth.as_deref(),
            Some("Bearer sekret-token"),
            "a same-origin search fetch must carry the configured upstream credentials"
        );
    }

    /// Off-origin `SearchQueryService` (the nuget.org azuresearch shape): the
    /// search is ALLOWED and served, but the actual outbound request to the
    /// off-origin host must carry NO Authorization header — while the
    /// same-origin index fetch in the same flow proves the credentials were
    /// configured and applied where permitted (#3130 / #2925).
    #[tokio::test]
    async fn test_remote_v3_search_off_origin_is_served_but_anonymous() {
        use wiremock::MockServer;
        if std::env::var("JWT_SECRET").is_err() && std::env::var("SSO_ENCRYPTION_KEY").is_err() {
            return;
        }
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        // Two servers on different ports = different origins.
        let index_host = MockServer::start().await;
        let search_host = MockServer::start().await;
        mount_v3_index_with(&index_host, Some(&format!("{}/query", search_host.uri()))).await;
        mount_search_endpoint(&search_host, &format!("{}/reg", index_host.uri())).await;

        let json = run_search_against(&fx, &index_host).await;

        let index_reqs = index_host.received_requests().await.expect("recorded");
        let index_fetch_credentialed = index_reqs
            .iter()
            .find(|r| r.url.path() == "/v3/index.json")
            .expect("service index must be fetched")
            .headers
            .get("authorization")
            .is_some();
        let search_reqs = search_host.received_requests().await.expect("recorded");
        let search_req = search_reqs
            .iter()
            .find(|r| r.url.path() == "/query")
            .expect("off-origin search host must be queried")
            .clone();
        let search_auth_header = search_req
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let q_forwarded = search_req
            .url
            .query_pairs()
            .any(|(k, v)| k == "q" && v == "newtonsoft");
        fx.teardown().await;

        assert!(
            index_fetch_credentialed,
            "control: the same-origin index fetch must carry the configured credentials, \
             proving they exist and are applied where permitted"
        );
        assert_eq!(
            search_auth_header, None,
            "the outbound off-origin search request must carry NO Authorization header"
        );
        assert!(q_forwarded, "client query must be forwarded upstream");
        assert_eq!(
            json["data"][0]["id"], "Newtonsoft.Json",
            "off-origin upstream search results are served to the client"
        );
    }

    #[tokio::test]
    async fn test_remote_v3_registration_discovers_and_rewrites_urls() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        mount_v3_index(&upstream).await;

        let reg_doc = serde_json::json!({
            "@id": format!("{}/reg/newtonsoft.json/index.json", upstream.uri()),
            "count": 1,
            "items": [{
                "catalogEntry": {
                    "id": "newtonsoft.json",
                    "version": "13.0.1",
                    "packageContent": format!("{}/flat/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg", upstream.uri())
                }
            }]
        });
        Mock::given(method("GET"))
            .and(path("/reg/newtonsoft.json/index.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(serde_json::to_string(&reg_doc).unwrap()),
            )
            .mount(&upstream)
            .await;

        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);

        let resp = super::registration_index(
            axum::extract::State(state.clone()),
            axum::Extension(None),
            axum::extract::Path((fx.repo_key.clone(), "Newtonsoft.Json".to_string())),
            crate::api::extractors::RequestBaseUrl("https://ak.example".to_string()),
        )
        .await;

        let resp = match resp {
            Ok(r) => r,
            Err(r) => {
                let s = r.status();
                fx.teardown().await;
                panic!("remote registration proxy must succeed, got {s}");
            }
        };
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let text = String::from_utf8_lossy(&body).to_string();
        let up_uri = upstream.uri();
        fx.teardown().await;

        // The repo key is random per fixture, so match on the stable AK host +
        // flatcontainer path suffix rather than a literal key.
        assert!(
            text.contains("https://ak.example/nuget/")
                && text.contains("/v3/flatcontainer/newtonsoft.json/13.0.1/"),
            "packageContent must be rewritten to the AK flatcontainer route: {text}"
        );
        assert!(
            !text.contains(&up_uri),
            "no upstream URL may leak to the client: {text}"
        );
    }

    #[tokio::test]
    async fn test_remote_v3_flatcontainer_versions_discovered() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        mount_v3_index(&upstream).await;

        Mock::given(method("GET"))
            .and(path("/flat/newtonsoft.json/index.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(r#"{"versions":["12.0.3","13.0.1"]}"#),
            )
            .mount(&upstream)
            .await;

        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);

        let resp = super::flatcontainer_versions(
            axum::extract::State(state.clone()),
            axum::Extension(None),
            axum::extract::Path((fx.repo_key.clone(), "Newtonsoft.Json".to_string())),
        )
        .await;
        let resp = match resp {
            Ok(r) => r,
            Err(r) => {
                let s = r.status();
                fx.teardown().await;
                panic!("remote flatcontainer version list must succeed, got {s}");
            }
        };
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let text = String::from_utf8_lossy(&body).to_string();
        fx.teardown().await;
        assert!(
            text.contains("13.0.1"),
            "version list must be proxied: {text}"
        );
    }

    #[tokio::test]
    async fn test_remote_v3_flatcontainer_download_streams() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        mount_v3_index(&upstream).await;

        let nupkg = b"PK\x03\x04-mock-nupkg-bytes";
        Mock::given(method("GET"))
            .and(path(
                "/flat/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/octet-stream")
                    .set_body_bytes(nupkg.as_ref()),
            )
            .mount(&upstream)
            .await;

        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);

        let resp = super::flatcontainer_download(
            axum::extract::State(state.clone()),
            axum::Extension(tdh::admin_auth_ext()),
            axum::extract::Path((
                fx.repo_key.clone(),
                "newtonsoft.json".to_string(),
                "13.0.1".to_string(),
                "newtonsoft.json.13.0.1.nupkg".to_string(),
            )),
            Default::default(),
        )
        .await;
        let resp = match resp {
            Ok(r) => r,
            Err(r) => {
                let s = r.status();
                fx.teardown().await;
                panic!("remote flatcontainer download must succeed, got {s}");
            }
        };
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        fx.teardown().await;
        assert_eq!(
            &body[..],
            nupkg.as_ref(),
            "streamed .nupkg must match upstream"
        );
    }

    /// #4528: a flat-container download whose id, version and file name
    /// arrive in mixed case must reach the all-lowercase upstream path the
    /// NuGet V3 flat-container protocol defines (nuget.org serves nothing
    /// else), and the same cache entry as the lowercase spelling. Only the
    /// id segment used to be lowercased, so the upstream answered 404.
    #[tokio::test]
    async fn test_remote_v3_flatcontainer_download_mixed_case_file_name_4528() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        mount_v3_index(&upstream).await;

        let nupkg = b"PK\x03\x04-mock-nupkg-bytes-4528";
        Mock::given(method("GET"))
            .and(path(
                "/flat/newtonsoft.json/13.0.3-beta1/newtonsoft.json.13.0.3-beta1.nupkg",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/octet-stream")
                    .set_body_bytes(nupkg.as_ref()),
            )
            .mount(&upstream)
            .await;

        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);

        let resp = super::flatcontainer_download(
            axum::extract::State(state.clone()),
            axum::Extension(tdh::admin_auth_ext()),
            axum::extract::Path((
                fx.repo_key.clone(),
                "Newtonsoft.Json".to_string(),
                "13.0.3-Beta1".to_string(),
                "Newtonsoft.Json.13.0.3-Beta1.nupkg".to_string(),
            )),
            Default::default(),
        )
        .await;
        let status = match &resp {
            Ok(r) => r.status(),
            Err(r) => r.status(),
        };
        let body = match resp {
            Ok(r) | Err(r) => to_bytes(r.into_body(), 1 << 20).await.unwrap(),
        };
        fx.teardown().await;
        assert_eq!(
            status,
            StatusCode::OK,
            "mixed-case flat-container download must reach the lowercase upstream path: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(&body[..], nupkg.as_ref());
    }

    // -----------------------------------------------------------------------
    // Missing-blob repair on the Remote arm
    //
    // `flatcontainer_download` reaches this branch only when a Remote repo has an
    // `artifacts` row for the package (a pre-#1278 proxy-cache row, a hydrated /
    // replicated copy, or a package published into the remote) while the object
    // itself is gone from storage. The row means the primary cache-miss arm above
    // is never entered, so this path needs its own coverage: it used to buffer the
    // re-pull at the 8 MiB metadata ceiling AND build the upstream URL by
    // concatenating `v3/flatcontainer/...` onto `upstream_url`, bypassing the
    // service-index discovery (#2775) that resolves the real `PackageBaseAddress`.
    // -----------------------------------------------------------------------

    /// Insert an `artifacts` row WITHOUT writing its blob — the "row exists but
    /// the object is missing from storage" state the Remote arm self-heals.
    /// `tdh::seed_artifact` cannot be used here: it puts the object, which turns
    /// every request into a warm cache hit and skips the repair branch entirely
    /// (exactly the gap the renamed warm-hit test used to hide).
    async fn seed_row_without_blob(
        fx: &tdh::Fixture,
        name: &str,
        version: &str,
        filename: &str,
        size_bytes: i64,
    ) -> Uuid {
        // Not a bare 64-hex SHA-256, so `normalize_expected_sha256` reads it as
        // "no enforceable digest" and the repair takes the UNVERIFIED streaming
        // route — which is what the two tests using this seed are about.
        seed_row_without_blob_with_checksum(
            fx,
            name,
            version,
            filename,
            size_bytes,
            "test-seed-missing-blob",
        )
        .await
    }

    /// As [`seed_row_without_blob`], but pins the row's `checksum_sha256`.
    ///
    /// A bare lowercase 64-hex value here is what routes the repair through the
    /// digest-verified buffered path (#2929).
    async fn seed_row_without_blob_with_checksum(
        fx: &tdh::Fixture,
        name: &str,
        version: &str,
        filename: &str,
        size_bytes: i64,
        checksum_sha256: &str,
    ) -> Uuid {
        let artifact_path = format!("v3/flatcontainer/{}/{}/{}", name, version, filename);
        let storage_key = format!("nuget/{}/{}/{}", name, version, filename);
        proxy_helpers::insert_artifact(
            &fx.pool,
            proxy_helpers::NewArtifact {
                repository_id: fx.repo_id,
                path: &artifact_path,
                name,
                version,
                size_bytes,
                checksum_sha256,
                content_type: "application/octet-stream",
                storage_key: &storage_key,
                uploaded_by: fx.user_id,
            },
        )
        .await
        .expect("insert artifacts row without blob")
    }

    /// Drive `flatcontainer_download` against an upstream that serves
    /// `upstream_body`, for a row seeded with `row_checksum` and no blob.
    ///
    /// Returns `(result, upstream_request_paths)`. The caller asserts; teardown
    /// happens here so a failing assertion never leaks fixture rows.
    async fn run_repair_with_row_checksum(
        package_id: &str,
        version: &str,
        upstream_body: &[u8],
        row_checksum: &str,
        calls: usize,
    ) -> Option<(Vec<Result<(StatusCode, Vec<u8>), StatusCode>>, Vec<String>)> {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let fx = tdh::Fixture::setup("remote", "nuget").await?;
        let upstream = MockServer::start().await;
        mount_v3_index(&upstream).await;

        let filename = format!("{}.{}.nupkg", package_id, version);
        let discovered_path = format!("/flat/{}/{}/{}", package_id, version, filename);
        Mock::given(method("GET"))
            .and(path(discovered_path))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/octet-stream")
                    .set_body_bytes(upstream_body.to_vec()),
            )
            .mount(&upstream)
            .await;

        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);

        seed_row_without_blob_with_checksum(
            &fx,
            package_id,
            version,
            &filename,
            upstream_body.len() as i64,
            row_checksum,
        )
        .await;

        let mut outcomes = Vec::new();
        for _ in 0..calls {
            let resp = super::flatcontainer_download(
                axum::extract::State(state.clone()),
                axum::Extension(tdh::admin_auth_ext()),
                axum::extract::Path((
                    fx.repo_key.clone(),
                    package_id.to_string(),
                    version.to_string(),
                    filename.clone(),
                )),
                Default::default(),
            )
            .await;
            outcomes.push(match resp {
                Ok(r) => {
                    let status = r.status();
                    let body = to_bytes(r.into_body(), 1 << 20).await.unwrap();
                    Ok((status, body.to_vec()))
                }
                Err(r) => Err(r.status()),
            });
        }

        let requested: Vec<String> = upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        fx.teardown().await;
        Some((outcomes, requested))
    }

    /// #2929: a repaired `.nupkg` whose bytes match the row's recorded
    /// `checksum_sha256` is served, and the write-back makes the next request a
    /// local hit rather than a second upstream pull.
    ///
    /// The companion to the mismatch test below: without this one, "refuse every
    /// repair" would also satisfy that assertion.
    #[tokio::test]
    async fn test_flatcontainer_repair_serves_a_body_matching_the_rows_digest_2929() {
        let body = b"PK\x03\x04-repaired-and-verified-nupkg-bytes".repeat(8);
        let digest = crate::services::storage_service::StorageService::calculate_hash(&body);

        let Some((outcomes, requested)) =
            run_repair_with_row_checksum("verified.package", "1.0.0", &body, &digest, 2).await
        else {
            return;
        };

        let (status, served) = match &outcomes[0] {
            Ok(v) => v.clone(),
            Err(status) => panic!("a digest-matching repair must succeed, got {status}"),
        };
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            &served[..],
            &body[..],
            "the verified repair must serve the upstream bytes in full"
        );

        match &outcomes[1] {
            Ok((status, served)) => {
                assert_eq!(*status, StatusCode::OK, "the warm read must succeed");
                assert_eq!(&served[..], &body[..], "the warm read must be identical");
            }
            Err(status) => panic!("the warm read must succeed, got {status}"),
        }

        let pulls = requested.iter().filter(|p| p.starts_with("/flat/")).count();
        assert_eq!(
            pulls, 1,
            "a verified repair must write back, so the second request is a local \
             hit; upstream saw {requested:?}"
        );
    }

    /// #2929 — the load-bearing one. VERIFY THEN SERVE.
    ///
    /// `check_artifact_download` authorises on the artifact row, so the hash an
    /// admin reviewed when releasing that row from quarantine has to be the hash
    /// the client actually receives. The repair re-pulls from upstream and writes
    /// back under the row's own storage key; if those bytes are never compared to
    /// the row's `checksum_sha256`, the quarantine decision was made about a blob
    /// nobody ever delivered.
    ///
    /// So a mismatching body must reach the client NOT AT ALL — not "truncated
    /// after the mismatch was noticed", which is why this path buffers instead of
    /// streaming. And it must not be written back: the second call below must
    /// fail exactly like the first, proving the bad body did not become a warm
    /// entry that later requests are served from.
    #[tokio::test]
    async fn test_flatcontainer_repair_refuses_a_body_failing_the_rows_digest_2929() {
        let body = b"PK\x03\x04-bytes-that-are-not-what-the-row-records".repeat(8);
        // Well-formed so it is actually enforced rather than being discarded as
        // "no digest available" by `normalize_expected_sha256`.
        let wrong = "b".repeat(64);
        assert_ne!(
            wrong,
            crate::services::storage_service::StorageService::calculate_hash(&body),
            "fixture digest must differ or the test proves nothing"
        );

        let Some((outcomes, requested)) =
            run_repair_with_row_checksum("forged.package", "2.0.0", &body, &wrong, 2).await
        else {
            return;
        };

        for (i, outcome) in outcomes.iter().enumerate() {
            match outcome {
                Err(status) => assert_eq!(
                    *status,
                    StatusCode::BAD_GATEWAY,
                    "call {i}: a digest mismatch must fail the repair explicitly"
                ),
                Ok((status, served)) => panic!(
                    "call {i}: a body failing the row's recorded digest must never be \
                     served (#2929); got {status} with {} bytes",
                    served.len()
                ),
            }
        }

        assert!(
            requested.iter().any(|p| p.starts_with("/flat/")),
            "the repair must actually have pulled upstream, or the refusal is \
             vacuous; upstream saw {requested:?}"
        );
    }

    /// The repair must re-pull through the **discovered** `PackageBaseAddress`,
    /// not a naive `{upstream_url}/v3/flatcontainer/...` concatenation.
    ///
    /// The upstream mock matches the discovered path with `.expect(1)`, and the
    /// test additionally inspects every request the upstream received: the outcome
    /// alone cannot distinguish the fix, because the pre-fix code fetched
    /// `{upstream}/v3/index.json/v3/flatcontainer/{id}/{version}/{file}` — which
    /// 404s against a real feed (nuget.org serves package content from
    /// `https://api.nuget.org/v3-flatcontainer/`), making the repair path broken
    /// on nuget.org regardless of package size.
    #[tokio::test]
    async fn test_flatcontainer_download_repairs_missing_blob_via_discovered_package_base() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        mount_v3_index(&upstream).await;

        let package_id = "newtonsoft.json";
        let version = "13.0.1";
        let filename = format!("{}.{}.nupkg", package_id, version);
        let nupkg = b"PK\x03\x04-repaired-nupkg-bytes";
        // The service index mounted above advertises `{upstream}/flat/` as the
        // PackageBaseAddress, so this is the only path a discovering client asks
        // for. Nothing is mounted for `v3/flatcontainer/...`.
        let discovered_path = format!("/flat/{}/{}/{}", package_id, version, filename);

        Mock::given(method("GET"))
            .and(path(discovered_path.clone()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/octet-stream")
                    .set_body_bytes(nupkg.as_ref()),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);

        seed_row_without_blob(&fx, package_id, version, &filename, nupkg.len() as i64).await;

        let resp = super::flatcontainer_download(
            axum::extract::State(state.clone()),
            axum::Extension(tdh::admin_auth_ext()),
            axum::extract::Path((
                fx.repo_key.clone(),
                package_id.to_string(),
                version.to_string(),
                filename.clone(),
            )),
            Default::default(),
        )
        .await;

        // Collect everything before tearing down, and assert afterwards, so a
        // failure never leaves fixture rows or the storage dir behind.
        let outcome = match resp {
            Ok(r) => {
                let status = r.status();
                let body = to_bytes(r.into_body(), 1 << 20).await.unwrap();
                Ok((status, body))
            }
            Err(r) => Err(r.status()),
        };
        let requested: Vec<String> = upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        fx.teardown().await;

        assert!(
            requested.contains(&discovered_path),
            "repair must fetch the discovered PackageBaseAddress path \
             ({discovered_path}); upstream saw {requested:?}"
        );
        assert!(
            !requested.iter().any(|p| p.contains("v3/flatcontainer")),
            "repair must not concatenate `v3/flatcontainer/...` onto upstream_url; \
             upstream saw {requested:?}"
        );
        let (status, body) = match outcome {
            Ok(v) => v,
            Err(status) => panic!("missing-blob repair must succeed, got {status}"),
        };
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            &body[..],
            nupkg.as_ref(),
            "repaired .nupkg must match upstream byte for byte"
        );
    }

    /// #2921: the streaming (no-enforceable-digest) repair warms only the
    /// SHARED proxy cache; the row's own `storage_key` stayed dangling
    /// forever, so every subsystem that reads it directly (scanning, quality
    /// gates, replication, promotion, signing, backup/export, the V2 OData
    /// download) kept seeing a missing blob. Once the proxy cache holds a
    /// committed copy, the next download must copy it back to the row's
    /// storage key — with NO extra upstream traffic — and serve from storage.
    #[tokio::test]
    async fn test_flatcontainer_repair_rematerializes_row_blob_from_warm_proxy_cache() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        mount_v3_index(&upstream).await;

        let package_id = "newtonsoft.json";
        let version = "13.0.1";
        let filename = format!("{}.{}.nupkg", package_id, version);
        let nupkg = b"PK\x03\x04-rematerialized-nupkg-bytes";
        let discovered_path = format!("/flat/{}/{}/{}", package_id, version, filename);

        // `.expect(1)`: the second request must be served without any further
        // upstream traffic — from the warm proxy cache via the healed row.
        Mock::given(method("GET"))
            .and(path(discovered_path.clone()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/octet-stream")
                    .set_body_bytes(nupkg.as_ref()),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);

        seed_row_without_blob(&fx, package_id, version, &filename, nupkg.len() as i64).await;
        let storage_key = format!("nuget/{}/{}/{}", package_id, version, filename);

        let download = || async {
            let resp = super::flatcontainer_download(
                axum::extract::State(state.clone()),
                axum::Extension(tdh::admin_auth_ext()),
                axum::extract::Path((
                    fx.repo_key.clone(),
                    package_id.to_string(),
                    version.to_string(),
                    filename.clone(),
                )),
                Default::default(),
            )
            .await;
            match resp {
                Ok(r) => {
                    let status = r.status();
                    let body = to_bytes(r.into_body(), 1 << 20).await.unwrap();
                    Ok((status, body))
                }
                Err(r) => Err(r.status()),
            }
        };

        // First request: cold cache -> streaming repair pulls from upstream
        // and tees into the proxy cache.
        let first = download().await;

        // The cache commit completes as the teed body is drained; wait for
        // the sidecar so the second request deterministically sees a warm,
        // committed entry.
        let sidecar = fx.storage_dir.join(format!(
            "proxy-cache/{}/v3/flatcontainer/{}/{}/{}/__cache_meta__.json",
            fx.repo_key, package_id, version, filename
        ));
        for _ in 0..100 {
            if sidecar.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let sidecar_committed = sidecar.exists();

        // Second request: must re-materialize the row's blob from the warm
        // cache and serve it from storage.
        let second = download().await;
        let healed_blob = std::fs::read(fx.storage_dir.join(&storage_key)).ok();

        fx.teardown().await;

        let (status, body) = first.unwrap_or_else(|s| panic!("first repair must succeed: {s}"));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], nupkg.as_ref());
        assert!(
            sidecar_committed,
            "streaming repair must commit the proxy-cache sidecar"
        );

        let (status, body) = second.unwrap_or_else(|s| panic!("second request must succeed: {s}"));
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            &body[..],
            nupkg.as_ref(),
            "healed serve must match upstream byte for byte"
        );
        assert_eq!(
            healed_blob.as_deref(),
            Some(nupkg.as_ref()),
            "the row's own storage_key must be re-materialized from the warm \
             proxy cache — a dangling row breaks scanning, replication, \
             backup and the V2 download"
        );
    }

    /// A repaired body larger than the buffered metadata ceiling
    /// (`DEFAULT_METADATA_MAX_BYTES`, 8 MiB) must be served in full. The old
    /// repair used `proxy_fetch_capped`, which does not truncate — it 502s as soon
    /// as the body would exceed the cap — so the repair failed outright for every
    /// package that legitimately exceeds it (`Microsoft.CodeAnalysis.*`,
    /// `Microsoft.ML.*`, `SkiaSharp.NativeAssets.*`, native-runtime packages).
    ///
    /// The body is non-uniform so a truncated or otherwise mangled stream cannot
    /// pass the byte-equality assertion by accident.
    #[tokio::test]
    async fn test_flatcontainer_download_repair_streams_body_above_metadata_cap() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;

        let package_id = "microsoft.codeanalysis.csharp";
        let version = "4.9.2";
        let filename = format!("{}.{}.nupkg", package_id, version);

        // 9 MiB > the 8 MiB buffered-metadata ceiling, with a non-repeating byte
        // pattern so truncation at any offset is detectable.
        let big: Vec<u8> = (0..9 * 1024 * 1024usize).map(|i| (i % 251) as u8).collect();
        assert!(big.len() > proxy_helpers::DEFAULT_METADATA_MAX_BYTES);

        // This fixture deliberately isolates the *cap* defect from the *URL*
        // defect, which would otherwise mask it. `mount_v3_index` advertises the
        // base at `/flat/` while `upstream_url` is the service-index document, so
        // the pre-fix concatenation produced an unmounted
        // `/v3/index.json/v3/flatcontainer/...` and the request 404'd before a
        // single byte was buffered — passing for the wrong reason.
        //
        // Here `upstream_url` is the bare base and the advertised
        // PackageBaseAddress is `{upstream}/v3/flatcontainer/`, so the naive
        // concatenation and the discovered address resolve to the *same* URL.
        // Both the old and new code therefore reach the body, and the only thing
        // that can fail is the 8 MiB ceiling. This is the shape a bare-base or
        // AK-to-AK remote actually has (see the service index built at
        // `nuget::service_index`), so it is a real configuration, not a contrivance.
        let index = serde_json::json!({
            "version": "3.0.0",
            "resources": [
                {
                    "@id": format!("{}/v3/flatcontainer/", upstream.uri()),
                    "@type": "PackageBaseAddress/3.0.0"
                }
            ]
        });
        // `nuget_service_index_url` trims the trailing slash and appends
        // `index.json`, so a bare base is discovered at `/index.json` — not
        // `/v3/index.json`, which is where a service-index-document upstream
        // would be.
        Mock::given(method("GET"))
            .and(path("/index.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(serde_json::to_string(&index).unwrap()),
            )
            .mount(&upstream)
            .await;

        let discovered_path = format!("/v3/flatcontainer/{}/{}/{}", package_id, version, filename);
        Mock::given(method("GET"))
            .and(path(discovered_path.clone()))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/octet-stream")
                    .set_body_bytes(big.clone()),
            )
            .expect(1)
            .mount(&upstream)
            .await;

        // Bare base, not the service-index document — see the note above.
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(upstream.uri())
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);

        seed_row_without_blob(&fx, package_id, version, &filename, big.len() as i64).await;

        let resp = super::flatcontainer_download(
            axum::extract::State(state.clone()),
            axum::Extension(tdh::admin_auth_ext()),
            axum::extract::Path((
                fx.repo_key.clone(),
                package_id.to_string(),
                version.to_string(),
                filename.clone(),
            )),
            Default::default(),
        )
        .await;

        let outcome = match resp {
            Ok(r) => {
                let status = r.status();
                let body = to_bytes(r.into_body(), 32 << 20).await.unwrap();
                Ok((status, body))
            }
            Err(r) => Err(r.status()),
        };
        let requested: Vec<String> = upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        fx.teardown().await;

        let (status, body) = match outcome {
            Ok(v) => v,
            Err(status) => panic!(
                "repair of a {} byte .nupkg must not be capped, got {status}; \
                 upstream saw {requested:?}",
                big.len()
            ),
        };
        // The point of the fixture: the body path really was requested, so a
        // failure above is the cap and not a misrouted URL.
        assert!(
            requested.iter().any(|p| p == &discovered_path),
            "upstream must have been asked for {discovered_path}; saw {requested:?}"
        );
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            body.len(),
            big.len(),
            "repaired .nupkg above the metadata cap must be served in full"
        );
        assert_eq!(
            &body[..],
            &big[..],
            "repaired .nupkg must be byte-identical"
        );
    }

    #[tokio::test]
    async fn test_remote_v2_find_packages_by_id_proxies_and_rewrites() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "chocolatey").await else {
            return;
        };
        let upstream = MockServer::start().await;

        let feed = format!(
            r#"<feed xml:base="{up}/"><entry><id>{up}/Packages(Id='git',Version='2.0')</id><content type="application/zip" src="{up}/package/git/2.0"/></entry></feed>"#,
            up = upstream.uri()
        );
        Mock::given(method("GET"))
            .and(path("/FindPackagesById()"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/atom+xml")
                    .set_body_string(feed),
            )
            .mount(&upstream)
            .await;

        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(upstream.uri())
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);

        let resp = super::v2_odata(
            axum::extract::State(state.clone()),
            axum::extract::Extension(None),
            axum::extract::Path((fx.repo_key.clone(), "FindPackagesById()".to_string())),
            axum::extract::RawQuery(Some("id='git'".to_string())),
            crate::api::extractors::RequestBaseUrl("https://ak.example".to_string()),
            Default::default(),
        )
        .await;
        let resp = match resp {
            Ok(r) => r,
            Err(r) => {
                let s = r.status();
                fx.teardown().await;
                panic!("remote V2 FindPackagesById must succeed, got {s}");
            }
        };
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let text = String::from_utf8_lossy(&body).to_string();
        let up_uri = upstream.uri();
        fx.teardown().await;
        assert!(
            text.contains("/v2/package/git/2.0"),
            "content src must be rewritten to the AK V2 route: {text}"
        );
        assert!(
            text.contains("https://ak.example/nuget/"),
            "rewritten URLs must be AK-hosted: {text}"
        );
        assert!(
            !text.contains(&up_uri),
            "no upstream URL may leak to the choco client: {text}"
        );
    }

    #[tokio::test]
    async fn test_remote_v2_package_download_streams() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "chocolatey").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let nupkg = b"PK\x03\x04-choco-nupkg";
        Mock::given(method("GET"))
            .and(path("/package/git/2.0"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/octet-stream")
                    .set_body_bytes(nupkg.as_ref()),
            )
            .mount(&upstream)
            .await;

        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(upstream.uri())
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);

        let resp = super::v2_odata(
            axum::extract::State(state.clone()),
            axum::extract::Extension(None),
            axum::extract::Path((fx.repo_key.clone(), "package/git/2.0".to_string())),
            axum::extract::RawQuery(None),
            crate::api::extractors::RequestBaseUrl("https://ak.example".to_string()),
            Default::default(),
        )
        .await;
        let resp = match resp {
            Ok(r) => r,
            Err(r) => {
                let s = r.status();
                fx.teardown().await;
                panic!("remote V2 package download must succeed, got {s}");
            }
        };
        assert_eq!(resp.status(), StatusCode::OK);
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        fx.teardown().await;
        assert_eq!(
            &body[..],
            nupkg.as_ref(),
            "streamed choco .nupkg must match upstream"
        );
    }

    // -----------------------------------------------------------------------
    // Advertised-location conformance (#2657 / #2587 class)
    //
    // These assert the URLs a NuGet V3 document hands a client against the REAL
    // router, mounted exactly where `api::routes` nests it (`/nuget`). The
    // `build_*` unit tests in the sibling `tests` module only prove a
    // *test-local* builder emits the string it was written to emit; they cannot
    // catch a production document advertising a URL that 404s. Regression guard:
    // the registration leaf `@id` was once emitted as
    // `.../registration/{id}/{version}.json`, for which no route exists — every
    // protocol-conformant client 404'd resolving a package version while
    // `search`/`index` passed (the #2587 rpm `<location>` shape, in NuGet).
    // -----------------------------------------------------------------------

    /// The NuGet routes mounted exactly where `api::routes` nests them. The
    /// advertised `@id`/`packageContent` URLs are absolute and carry the
    /// `/nuget` prefix, so a router mounted at the root could not resolve them —
    /// the mount point is part of what these tests pin.
    fn mounted_router() -> Router<SharedState> {
        Router::new().nest("/nuget", super::router())
    }

    /// Resolve a (possibly relative) advertised URL the way a client does —
    /// against the URL of the document that advertised it — and return the
    /// path+query to request, dropping any `#fragment` (a client strips the
    /// fragment before the GET, so the server never sees it).
    fn resolve_advertised(document_url: &str, advertised: &str) -> String {
        let base = reqwest::Url::parse(document_url).expect("document url");
        let joined = base.join(advertised).expect("advertised url must resolve");
        joined[url::Position::BeforePath..url::Position::AfterQuery].to_string()
    }

    /// Every URL a NuGet V3 client dereferences — the service-index resources,
    /// the registration index, its per-version leaf `@id`, and the
    /// `packageContent` .nupkg link — must resolve against the real router, not
    /// merely against a test-local string builder.
    #[tokio::test]
    async fn test_advertised_v3_urls_resolve_against_real_router() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };

        let package_id = "Qa.AdUrlPkg";
        let package_id_lower = package_id.to_lowercase();
        let version = "1.2.3";
        let nupkg = build_nupkg(package_id, version, "advertised-url probe");

        // Publish through the real push handler so the document is rendered from
        // real `artifacts` rows.
        {
            let app = f.router_with_auth(mounted_router());
            let (status, body) = tdh::send(
                app,
                tdh::put(
                    format!("/nuget/{}/api/v2/package", f.repo_key),
                    bytes::Bytes::from(nupkg.clone()),
                ),
            )
            .await;
            if !status.is_success() {
                f.teardown().await;
                panic!("push failed: {status} {}", String::from_utf8_lossy(&body));
            }
        }

        // Helper: GET a path anonymously (read paths need no auth) and parse JSON.
        async fn get_json(f: &tdh::Fixture, path: String) -> (StatusCode, serde_json::Value) {
            let app = f.router_anon(mounted_router());
            let (status, body) = tdh::send(app, tdh::get(path)).await;
            (
                status,
                serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null),
            )
        }

        // 1. Service index → the RegistrationsBaseUrl and PackageBaseAddress
        //    resources a client discovers first.
        let index_path = format!("/nuget/{}/v3/index.json", f.repo_key);
        let index_doc_url = format!("http://ak.test{index_path}");
        let (index_status, index) = get_json(&f, index_path.clone()).await;

        let resource_id = |ty: &str| -> String {
            index
                .get("resources")
                .and_then(|r| r.as_array())
                .and_then(|arr| {
                    arr.iter()
                        .find(|res| res.get("@type").and_then(|v| v.as_str()) == Some(ty))
                })
                .and_then(|res| res.get("@id").and_then(|v| v.as_str()))
                .unwrap_or_default()
                .to_string()
        };
        let reg_base = resource_id("RegistrationsBaseUrl");
        let flat_base = resource_id("PackageBaseAddress/3.0.0");

        // 2. Registration index — resolved by appending `{id}/index.json` to the
        //    advertised RegistrationsBaseUrl, exactly as a client builds it.
        let reg_index_advertised = format!("{}{}/index.json", reg_base, package_id_lower);
        let reg_index_path = resolve_advertised(&index_doc_url, &reg_index_advertised);
        let reg_doc_url = format!("http://ak.test{reg_index_path}");
        let (reg_status, reg) = get_json(&f, reg_index_path.clone()).await;

        // 3. The registration leaf `@id` + `packageContent` the document
        //    advertises for the published version.
        let leaf = reg
            .get("items")
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .and_then(|page| page.get("items"))
            .and_then(|v| v.as_array())
            .and_then(|a| a.first())
            .cloned()
            .unwrap_or(serde_json::Value::Null);
        let leaf_id = leaf
            .get("@id")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();
        let package_content = leaf
            .get("packageContent")
            .and_then(|v| v.as_str())
            .unwrap_or_default()
            .to_string();

        let leaf_path = if leaf_id.is_empty() {
            String::new()
        } else {
            resolve_advertised(&reg_doc_url, &leaf_id)
        };
        let content_path = if package_content.is_empty() {
            String::new()
        } else {
            resolve_advertised(&reg_doc_url, &package_content)
        };

        // 4. Flat-container version list — appended to the advertised
        //    PackageBaseAddress the same way a client resolves it.
        let flat_advertised = format!("{}{}/index.json", flat_base, package_id_lower);
        let flat_path = resolve_advertised(&index_doc_url, &flat_advertised);

        // Follow each advertised URL against the real router.
        let leaf_status = if leaf_path.is_empty() {
            StatusCode::NOT_FOUND
        } else {
            get_json(&f, leaf_path.clone()).await.0
        };
        let (content_status, content_body) = if content_path.is_empty() {
            (StatusCode::NOT_FOUND, bytes::Bytes::new())
        } else {
            let app = f.router_anon(mounted_router());
            tdh::send(app, tdh::get(content_path.clone())).await
        };
        let flat_status = get_json(&f, flat_path.clone()).await.0;

        f.teardown().await;

        assert_eq!(index_status, StatusCode::OK, "service index");
        assert_ne!(
            reg_base, "",
            "service index must advertise a RegistrationsBaseUrl"
        );
        assert_ne!(
            flat_base, "",
            "service index must advertise a PackageBaseAddress"
        );
        assert_eq!(
            reg_status,
            StatusCode::OK,
            "advertised registration index ({reg_index_path})"
        );
        assert_eq!(
            leaf_status,
            StatusCode::OK,
            "the registration leaf @id ({leaf_id}) must resolve, not 404"
        );
        assert_eq!(
            content_status,
            StatusCode::OK,
            "the advertised packageContent ({package_content}) must resolve, not 404"
        );
        assert_eq!(
            &content_body[..],
            nupkg.as_slice(),
            "packageContent must serve the published .nupkg bytes"
        );
        assert_eq!(
            flat_status,
            StatusCode::OK,
            "the advertised PackageBaseAddress version list ({flat_path}) must resolve, not 404"
        );
    }

    /// A `.nupkg` whose `.nuspec` carries `dependencies_xml` inside `<metadata>`.
    fn build_nupkg_with_dependencies(id: &str, version: &str, dependencies_xml: &str) -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file(
            format!("{id}.nuspec"),
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        let nuspec = format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n\
             <package xmlns=\"http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd\">\r\n\
             <metadata>\r\n<id>{id}</id>\r\n<version>{version}</version>\r\n\
             <authors>Test Author</authors>\r\n<description>deps</description>\r\n\
             {dependencies_xml}\r\n</metadata>\r\n</package>"
        );
        zip.write_all(nuspec.as_bytes()).unwrap();
        zip.finish().unwrap().into_inner()
    }

    async fn push_nupkg_bytes(f: &tdh::Fixture, nupkg: Vec<u8>) {
        let app = f.router_with_auth(super::router());
        let req = tdh::put(
            format!("/{}/api/v2/package", f.repo_key),
            bytes::Bytes::from(nupkg),
        );
        let (status, body) = tdh::send(app, req).await;
        assert!(
            status.is_success(),
            "push failed: {status} {:?}",
            String::from_utf8_lossy(&body)
        );
    }

    const GROUPED_6647: &str = "<dependencies>\
         <group targetFramework=\".NETFramework4.5\" />\
         <group targetFramework=\"net8.0\">\
           <dependency id=\"Newtonsoft.Json\" version=\"13.0.1\" exclude=\"Build,Analyzers\" />\
           <dependency id=\"Serilog\" version=\"[3.0,4.0)\" />\
         </group>\
         </dependencies>";

    const FLAT_6647: &str = "<dependencies>\
         <dependency id=\"Dapper\" version=\"2.1\" />\
         <dependency id=\"Polly\" />\
         </dependencies>";

    /// The leaves of a single-page registration index, by version.
    async fn registration_entries(
        f: &tdh::Fixture,
        repo_key: &str,
        id: &str,
    ) -> std::collections::HashMap<String, serde_json::Value> {
        let (status, json) =
            get_json(f, format!("/{repo_key}/v3/registration/{id}/index.json")).await;
        assert_eq!(status, StatusCode::OK, "registration of {id}; body={json}");
        json["items"][0]["items"]
            .as_array()
            .expect("leaves")
            .iter()
            .map(|leaf| {
                let entry = leaf["catalogEntry"].clone();
                (entry["version"].as_str().unwrap().to_string(), entry)
            })
            .collect()
    }

    async fn registration_entry(f: &tdh::Fixture, repo_key: &str, id: &str) -> serde_json::Value {
        let entries = registration_entries(f, repo_key, id).await;
        assert_eq!(entries.len(), 1);
        entries.into_values().next().unwrap()
    }

    fn assert_grouped_dependencies_6647(entry: &serde_json::Value) {
        let groups = entry["dependencyGroups"]
            .as_array()
            .unwrap_or_else(|| panic!("dependencyGroups missing: {entry}"));
        assert_eq!(groups.len(), 2, "{entry}");
        assert_eq!(groups[0]["targetFramework"], ".NETFramework4.5");
        assert_eq!(groups[0]["@type"], "PackageDependencyGroup");
        assert_eq!(groups[0]["dependencies"], serde_json::json!([]));
        assert_eq!(groups[1]["targetFramework"], "net8.0");
        let deps = groups[1]["dependencies"].as_array().expect("dependencies");
        assert_eq!(deps.len(), 2);
        assert_eq!(deps[0]["id"], "Newtonsoft.Json");
        assert_eq!(deps[0]["range"], "[13.0.1, )");
        assert_eq!(deps[0]["@type"], "PackageDependency");
        assert!(deps[0]["registration"]
            .as_str()
            .unwrap()
            .ends_with("/v3/registration/newtonsoft.json/index.json"));
        assert_eq!(deps[1]["id"], "Serilog");
        assert_eq!(deps[1]["range"], "[3.0.0, 4.0.0)");
    }

    /// Drop `dependencyGroups` from every row of `repo_id`, as a package
    /// pushed before #6647 was stored.
    async fn forget_dependencies(pool: &sqlx::PgPool, repo_id: Uuid) {
        sqlx::query(
            "UPDATE artifact_metadata SET metadata = metadata - 'dependencyGroups' \
             WHERE artifact_id IN (SELECT id FROM artifacts WHERE repository_id = $1)",
        )
        .bind(repo_id)
        .execute(pool)
        .await
        .unwrap();
    }

    /// `dependencyGroups` of each row of `id` in `repo_id`, by version (`None`
    /// when the key is absent).
    async fn recorded_dependencies(
        pool: &sqlx::PgPool,
        repo_id: Uuid,
        id: &str,
    ) -> std::collections::HashMap<String, Option<serde_json::Value>> {
        let rows: Vec<(String, Option<serde_json::Value>)> = sqlx::query_as(
            "SELECT a.version, am.metadata->'dependencyGroups' FROM artifacts a \
             LEFT JOIN artifact_metadata am ON am.artifact_id = a.id \
             WHERE a.repository_id = $1 AND LOWER(a.name) = $2",
        )
        .bind(repo_id)
        .bind(id)
        .fetch_all(pool)
        .await
        .unwrap();
        rows.into_iter().collect()
    }

    /// Read the registration until the background backfill has recorded
    /// `expected` rows of `id` (each read retries a skipped backfill).
    async fn await_backfill(f: &tdh::Fixture, repo_key: &str, id: &str, expected: usize) {
        for _ in 0..100 {
            let _ = registration_entries(f, repo_key, id).await;
            let recorded = recorded_dependencies(&f.pool, f.repo_id, id).await;
            if recorded.values().filter(|v| v.is_some()).count() >= expected {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!(
            "backfill of {id} did not record {expected} rows: {:?}",
            recorded_dependencies(&f.pool, f.repo_id, id).await
        );
    }

    // #6647: the registration a V3 client (Visual Studio) shows dependencies
    // from carried no `dependencyGroups` for a hosted package.
    #[tokio::test]
    async fn registration_reports_nuspec_dependencies_6647() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        push_nupkg_bytes(
            &f,
            build_nupkg_with_dependencies("Qa.Grouped6647", "1.0.0", GROUPED_6647),
        )
        .await;
        push_nupkg_bytes(
            &f,
            build_nupkg_with_dependencies("Qa.Flat6647", "1.0.0", FLAT_6647),
        )
        .await;
        push_pkg(&f, &f.repo_key, "Qa.NoDeps6647", "1.0.0", "no deps").await;

        let grouped = registration_entry(&f, &f.repo_key, "qa.grouped6647").await;
        assert_grouped_dependencies_6647(&grouped);

        let flat = registration_entry(&f, &f.repo_key, "qa.flat6647").await;
        let groups = flat["dependencyGroups"]
            .as_array()
            .expect("flat dependencyGroups");
        assert_eq!(groups.len(), 1, "{flat}");
        assert!(groups[0].get("targetFramework").is_none(), "{flat}");
        let deps = groups[0]["dependencies"].as_array().unwrap();
        assert_eq!(deps[0]["id"], "Dapper");
        assert_eq!(deps[0]["range"], "[2.1.0, )");
        assert_eq!(deps[1]["id"], "Polly");
        assert_eq!(deps[1]["range"], "(, )");

        let none = registration_entry(&f, &f.repo_key, "qa.nodeps6647").await;
        assert!(none.get("dependencyGroups").is_none(), "{none}");

        f.teardown().await;
    }

    // #6647: packages pushed before dependencies were recorded get them from
    // their stored `.nupkg` in the background. A row that can never be read
    // (here: its object no longer matches its sha256) is recorded with none
    // and does not stop the older rows; a deleted row is left alone.
    #[tokio::test]
    async fn registration_backfills_dependencies_of_older_packages_6647() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        for version in ["1.0.0", "2.0.0", "3.0.0"] {
            push_nupkg_bytes(
                &f,
                build_nupkg_with_dependencies("Qa.Old6647", version, GROUPED_6647),
            )
            .await;
        }
        forget_dependencies(&f.pool, f.repo_id).await;
        sqlx::query(
            "UPDATE artifacts SET is_deleted = true \
             WHERE repository_id = $1 AND LOWER(name) = 'qa.old6647' AND version = '2.0.0'",
        )
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE artifacts SET checksum_sha256 = repeat('0', 64) \
             WHERE repository_id = $1 AND LOWER(name) = 'qa.old6647' AND version = '3.0.0'",
        )
        .bind(f.repo_id)
        .execute(&f.pool)
        .await
        .unwrap();

        await_backfill(&f, &f.repo_key, "qa.old6647", 2).await;
        let recorded = recorded_dependencies(&f.pool, f.repo_id, "qa.old6647").await;
        assert_eq!(
            recorded["1.0.0"]
                .as_ref()
                .and_then(|v| v.as_array())
                .map(Vec::len),
            Some(2),
            "{recorded:?}"
        );
        assert_eq!(
            recorded["3.0.0"],
            Some(serde_json::json!([])),
            "{recorded:?}"
        );
        assert_eq!(
            recorded["2.0.0"], None,
            "a deleted row is not touched: {recorded:?}"
        );

        let entries = registration_entries(&f, &f.repo_key, "qa.old6647").await;
        assert_grouped_dependencies_6647(&entries["1.0.0"]);
        assert!(entries["3.0.0"].get("dependencyGroups").is_none());

        f.teardown().await;
    }

    // #6647: a virtual repository serves its hosted member's dependencies, and
    // backfills an older member row through the member's own storage.
    #[tokio::test]
    async fn virtual_registration_reports_and_backfills_dependencies_6647() {
        let Some(f) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        push_nupkg_bytes(
            &f,
            build_nupkg_with_dependencies("Qa.Virt6647", "1.0.0", GROUPED_6647),
        )
        .await;
        let (vid, vkey) = create_virtual_with_member(&f.pool, f.repo_id).await;

        let entry = registration_entry(&f, &vkey, "qa.virt6647").await;
        assert_grouped_dependencies_6647(&entry);

        forget_dependencies(&f.pool, f.repo_id).await;
        let entry = registration_entry(&f, &vkey, "qa.virt6647").await;
        assert!(
            entry.get("dependencyGroups").is_none(),
            "served as stored: {entry}"
        );
        await_backfill(&f, &vkey, "qa.virt6647", 1).await;
        let entry = registration_entry(&f, &vkey, "qa.virt6647").await;
        assert_grouped_dependencies_6647(&entry);

        drop_virtual(&f.pool, vid).await;
        f.teardown().await;
    }
}

/// A Virtual NuGet repository must federate a package id across its members
/// instead of letting whichever half answers first hide the other.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod virtual_federation_tests {
    use super::{proxy_v2_download, ProbeFallback};
    use axum::http::StatusCode;

    use crate::api::handlers::test_db_helpers as tdh;

    /// A LEGACY V2-only upstream: an OData feed with no `/v3/index.json`.
    async fn v2_only_upstream(package_id: &str, version: &str) -> wiremock::MockServer {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        let feed = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">
  <entry>
    <title type="text">{package_id}</title>
    <content type="application/zip" src="{uri}/api/v2/package/{package_id}/{version}"/>
    <m:properties><d:Version>{version}</d:Version></m:properties>
  </entry>
</feed>"#,
            uri = upstream.uri()
        );
        // The OData verbs answer the feed; `/index.json` is deliberately NOT
        // mounted, so the service index 404s exactly as a real V2 feed does.
        for verb in ["/api/v2/FindPackagesById()", "/api/v2/Search()"] {
            Mock::given(method("GET"))
                .and(wiremock::matchers::path(verb))
                .respond_with(
                    ResponseTemplate::new(200)
                        .insert_header("content-type", "application/atom+xml;charset=utf-8")
                        .set_body_string(feed.clone()),
                )
                .mount(&upstream)
                .await;
        }
        upstream
    }

    /// Mount the V2 package-content route so a member can serve bytes.
    async fn mount_v2_package_bytes(
        upstream: &wiremock::MockServer,
        package_id: &str,
        version: &str,
        bytes: &'static [u8],
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        Mock::given(method("GET"))
            .and(path(format!("/api/v2/package/{package_id}/{version}")))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(bytes))
            .mount(upstream)
            .await;
    }

    /// A V3 upstream that advertises a `SearchQueryService` and answers it.
    async fn v3_upstream_with_search(package_id: &str, version: &str) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        let index = serde_json::json!({
            "version": "3.0.0",
            "resources": [
                {"@id": format!("{}/flat/", upstream.uri()), "@type": "PackageBaseAddress/3.0.0"},
                {"@id": format!("{}/query", upstream.uri()), "@type": "SearchQueryService"},
            ],
        });
        Mock::given(method("GET"))
            .and(path("/v3/index.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(index.to_string()),
            )
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/query"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(
                        serde_json::json!({
                            "totalHits": 1,
                            "data": [{"id": package_id, "version": version, "description": ""}],
                        })
                        .to_string(),
                    ),
            )
            .mount(&upstream)
            .await;
        upstream
    }

    /// Link a remote member carrying `upstream_url` into the fixture's virtual
    /// repository and grant the fixture user read access.
    pub(super) async fn link_remote_member(
        fx: &tdh::Fixture,
        upstream_url: String,
        priority: i32,
    ) -> (uuid::Uuid, std::path::PathBuf) {
        let (member_id, _key, dir) = tdh::create_repo(&fx.pool, "remote", "nuget").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(upstream_url)
            .bind(member_id)
            .execute(&fx.pool)
            .await
            .expect("set member upstream");
        tdh::link_virtual_member(&fx.pool, fx.repo_id, member_id, priority).await;
        tdh::grant_repo_access(&fx.pool, member_id, fx.user_id).await;
        (member_id, dir)
    }

    /// A V2-only upstream whose Search() response contains several versions
    /// for one package. The missing `/index.json` makes protocol discovery take
    /// the legacy V2 path just as it would for a real V2 remote.
    async fn v2_search_upstream(package_id: &str, versions: &[&str]) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        let entries: String = versions
            .iter()
            .map(|version| {
                format!(
                    r#"<entry><title type="text">{package_id}</title><m:properties><d:Id>{package_id}</d:Id><d:Version>{version}</d:Version></m:properties></entry>"#
                )
            })
            .collect();
        let feed = format!(
            r#"<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">{entries}</feed>"#
        );
        Mock::given(method("GET"))
            .and(path("/api/v2/Search()"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/atom+xml;charset=utf-8")
                    .set_body_string(feed),
            )
            .mount(&upstream)
            .await;
        upstream
    }

    /// The V3 search route must merge version rows from every V2 remote member,
    /// rather than keeping the first member's package result. This is the
    /// end-to-end regression for the reported `dotnet package search` behavior.
    #[tokio::test]
    async fn virtual_v3_search_aggregates_versions_from_multiple_v2_members() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let first = v2_search_upstream("Inoa.Cli", &["1.15.1", "1.76.2"]).await;
        let second = v2_search_upstream("Inoa.Cli", &["1.77.0", "1.77.0-rc.1"]).await;
        let (first_id, first_dir) =
            link_remote_member(&fx, format!("{}/api/v2", first.uri()), 1).await;
        let (second_id, second_dir) =
            link_remote_member(&fx, format!("{}/api/v2", second.uri()), 2).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!("/{}/v3/search?q=Inoa.Cli", fx.repo_key)),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, first_id, &first_dir).await;
        tdh::cleanup_member_repo(&fx.pool, second_id, &second_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let document: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(document["totalHits"], 1);
        assert_eq!(document["data"][0]["id"], "Inoa.Cli");
        assert_eq!(document["data"][0]["version"], "1.77.0");
        let versions: Vec<&str> = document["data"][0]["versions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["version"].as_str())
            .collect();
        assert_eq!(versions, ["1.15.1", "1.76.2", "1.77.0", "1.77.0-rc.1"]);
    }

    /// The unpaged V2 Search() walk keeps at most `MAX_V2_SEARCH_ENTRIES`
    /// rows, however many one upstream page carries (#4976).
    #[tokio::test]
    async fn virtual_v3_search_caps_rows_read_from_a_v2_member() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let versions: Vec<String> = (0..super::MAX_V2_SEARCH_ENTRIES + 50)
            .map(|i| format!("1.0.{i}"))
            .collect();
        let version_refs: Vec<&str> = versions.iter().map(String::as_str).collect();
        let upstream = v2_search_upstream("Dense.Pkg", &version_refs).await;
        let (member_id, member_dir) =
            link_remote_member(&fx, format!("{}/api/v2", upstream.uri()), 1).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!("/{}/v3/search?q=Dense.Pkg", fx.repo_key)),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let document: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            document["data"][0]["versions"].as_array().unwrap().len(),
            super::MAX_V2_SEARCH_ENTRIES
        );
    }

    /// A V2 upstream that exposes the second page through an Atom continuation
    /// link. The `&amp;` in the link exercises XML attribute decoding as well as
    /// the pagination loop.
    async fn paginated_v2_upstream() -> wiremock::MockServer {
        use wiremock::matchers::{method, path, query_param, query_param_is_missing};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        let first_page = format!(
            r#"<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">
  <entry><title type="text">paged</title><m:properties><d:Id>paged</d:Id><d:Version>1.0.0</d:Version></m:properties></entry>
  <link rel="next" href="{}/api/v2/FindPackagesById()?id='paged'&amp;semVerLevel=2.0.0&amp;$skiptoken=page-2" />
</feed>"#,
            upstream.uri()
        );
        let second_page = r#"<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">
  <entry><title type="text">paged</title><m:properties><d:Id>paged</d:Id><d:Version>2.0.0</d:Version></m:properties></entry>
</feed>"#;

        Mock::given(method("GET"))
            .and(path("/api/v2/FindPackagesById()"))
            .and(query_param("$skiptoken", "page-2"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/atom+xml")
                    .set_body_string(second_page),
            )
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/v2/FindPackagesById()"))
            .and(query_param_is_missing("$skiptoken"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/atom+xml")
                    .set_body_string(first_page),
            )
            .mount(&upstream)
            .await;
        upstream
    }

    /// Pagination must survive the virtual-repository federation boundary:
    /// the V2 member contributes both pages to the V3 registration document,
    /// rather than only the first upstream page.
    #[tokio::test]
    async fn virtual_v3_registration_follows_v2_continuation_pages() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = paginated_v2_upstream().await;
        let (member_id, member_dir) =
            link_remote_member(&fx, format!("{}/api/v2", upstream.uri()), 1).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!("/{}/v3/registration/paged/index.json", fx.repo_key)),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let document: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let versions: Vec<&str> = document["items"][0]["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["catalogEntry"]["version"].as_str())
            .collect();
        assert_eq!(versions, ["1.0.0", "2.0.0"]);
    }

    /// Mount one page of `FindPackagesById()?id='paged'`: `skiptoken` selects
    /// the page (`None` is the first), `next_href` is written verbatim into
    /// the feed-level `<link rel="next">` (XML-escaped as a real feed does).
    async fn mount_v2_page(
        upstream: &wiremock::MockServer,
        skiptoken: Option<&str>,
        versions: &[&str],
        next_href: Option<String>,
    ) {
        use wiremock::matchers::{method, path, query_param, query_param_is_missing};
        use wiremock::{Mock, ResponseTemplate};

        let entries: String = versions
            .iter()
            .map(|v| {
                format!(
                    r#"<entry><title type="text">paged</title><m:properties><d:Id>paged</d:Id><d:Version>{v}</d:Version></m:properties></entry>"#
                )
            })
            .collect();
        let next = next_href
            .map(|href| {
                format!(
                    r#"<link rel="next" href="{}" />"#,
                    href.replace('&', "&amp;")
                )
            })
            .unwrap_or_default();
        let body = format!(
            r#"<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">{entries}{next}</feed>"#
        );
        let mock = Mock::given(method("GET")).and(path("/api/v2/FindPackagesById()"));
        let mock = match skiptoken {
            Some(token) => mock.and(query_param("$skiptoken", token)),
            None => mock.and(query_param_is_missing("$skiptoken")),
        };
        mock.respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/atom+xml")
                .set_body_string(body),
        )
        .mount(upstream)
        .await;
    }

    /// A Remote repository over a V2 upstream answers its V3 registration and
    /// flat-container version list from EVERY page of `FindPackagesById()`
    /// (#4856): a relative continuation, an absolute one, and a row repeated
    /// across pages (listed once).
    #[tokio::test]
    async fn remote_v3_surface_follows_v2_continuation_pages() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = wiremock::MockServer::start().await;
        mount_v2_page(
            &upstream,
            None,
            &["1.0.0"],
            Some("FindPackagesById()?id='paged'&$skiptoken=page-2".to_string()),
        )
        .await;
        mount_v2_page(
            &upstream,
            Some("page-2"),
            &["1.0.0", "2.0.0", "2.1.0"],
            Some(format!(
                "{}/api/v2/FindPackagesById()?id='paged'&$skiptoken=page-3",
                upstream.uri()
            )),
        )
        .await;
        mount_v2_page(&upstream, Some("page-3"), &["3.0.0"], None).await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/api/v2", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set upstream");

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let app = || tdh::router_with_auth(super::router(), state.clone(), auth.clone());
        let (reg_status, reg_body) = tdh::send(
            app(),
            tdh::get(format!("/{}/v3/registration/paged/index.json", fx.repo_key)),
        )
        .await;
        let (flat_status, flat_body) = tdh::send(
            app(),
            tdh::get(format!(
                "/{}/v3/flatcontainer/paged/index.json",
                fx.repo_key
            )),
        )
        .await;
        fx.teardown().await;

        assert_eq!(
            reg_status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&reg_body)
        );
        let document: serde_json::Value = serde_json::from_slice(&reg_body).unwrap();
        let mut versions: Vec<&str> = document["items"][0]["items"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|item| item["catalogEntry"]["version"].as_str())
            .collect();
        versions.sort_unstable();
        assert_eq!(versions, ["1.0.0", "2.0.0", "2.1.0", "3.0.0"]);

        assert_eq!(
            flat_status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&flat_body)
        );
        let index: serde_json::Value = serde_json::from_slice(&flat_body).unwrap();
        assert_eq!(
            index["versions"],
            serde_json::json!(["1.0.0", "2.0.0", "2.1.0", "3.0.0"])
        );
    }

    /// A continuation that leaves the configured upstream origin is not
    /// followed: the other host receives no request (it would carry the
    /// repository's upstream credentials) and the pages already read are
    /// still served rather than failing the request.
    #[tokio::test]
    async fn v2_continuation_to_another_origin_is_not_followed() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let foreign = wiremock::MockServer::start().await;
        mount_v2_page(&foreign, Some("page-2"), &["9.9.9"], None).await;
        let upstream = wiremock::MockServer::start().await;
        mount_v2_page(
            &upstream,
            None,
            &["1.0.0"],
            Some(format!(
                "{}/api/v2/FindPackagesById()?id='paged'&$skiptoken=page-2",
                foreign.uri()
            )),
        )
        .await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/api/v2", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set upstream");

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!(
                "/{}/v3/flatcontainer/paged/index.json",
                fx.repo_key
            )),
        )
        .await;
        let foreign_requests = foreign.received_requests().await.unwrap_or_default();
        fx.teardown().await;

        assert!(
            foreign_requests.is_empty(),
            "the off-origin continuation must not be requested"
        );
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        let index: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(index["versions"], serde_json::json!(["1.0.0"]));
    }

    /// #4021 — the V2 feed of a virtual repository listed hosted members only:
    /// the member list was resolved and then discarded. Both a V2-speaking and
    /// a V3-speaking remote member must appear, and a hosted member's copy of a
    /// coordinate must win over a remote member's.
    #[tokio::test]
    async fn v2_feed_of_a_virtual_repo_lists_every_member() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let v2_upstream = v2_only_upstream("v2pkg", "2.0.0").await;
        let v3_upstream = v3_upstream_with_search("v3pkg", "3.0.0").await;

        let (hosted_id, _hosted_key, hosted_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, 1).await;
        tdh::grant_repo_access(&fx.pool, hosted_id, fx.user_id).await;
        seed_local_version(&fx.pool, hosted_id, "hostedpkg", "1.0.0", fx.user_id).await;
        let (v2_id, v2_dir) =
            link_remote_member(&fx, format!("{}/api/v2", v2_upstream.uri()), 2).await;
        let (v3_id, v3_dir) =
            link_remote_member(&fx, format!("{}/v3/index.json", v3_upstream.uri()), 3).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!("/{}/v2/Search()?searchTerm=''", fx.repo_key)),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        tdh::cleanup_member_repo(&fx.pool, v2_id, &v2_dir).await;
        tdh::cleanup_member_repo(&fx.pool, v3_id, &v3_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let feed = String::from_utf8_lossy(&body);
        assert!(feed.contains("hostedpkg"), "hosted member missing: {feed}");
        assert!(feed.contains("v2pkg"), "V2 member missing: {feed}");
        assert!(feed.contains("v3pkg"), "V3 member missing: {feed}");
    }

    /// The legacy V2 download route must fall through to the members too, and
    /// honour the configured priority: a hosted member at priority 1 beats a
    /// remote member holding the same coordinate.
    #[tokio::test]
    async fn v2_download_from_a_virtual_repo_walks_members_in_priority_order() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = v2_only_upstream("remoteonly", "2.0.0").await;
        mount_v2_package_bytes(&upstream, "remoteonly", "2.0.0", b"remote member bytes").await;

        let (hosted_id, _hosted_key, hosted_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, 1).await;
        tdh::grant_repo_access(&fx.pool, hosted_id, fx.user_id).await;
        let (remote_id, remote_dir) =
            link_remote_member(&fx, format!("{}/api/v2", upstream.uri()), 2).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!("/{}/v2/package/remoteonly/2.0.0", fx.repo_key)),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
        fx.teardown().await;

        assert_eq!(
            status,
            StatusCode::OK,
            "the V2 download must reach a remote member: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(&body[..], b"remote member bytes");
    }

    /// A V2-only upstream whose `index.json` answers `status` instead of 404,
    /// the way many real V2 servers do (400, 401, 403, 5xx).
    async fn v2_upstream_whose_index_errors(
        package_id: &str,
        version: &str,
        status: u16,
    ) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let upstream = v2_only_upstream(package_id, version).await;
        Mock::given(method("GET"))
            .and(path("/api/v2/index.json"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&upstream)
            .await;
        upstream
    }

    /// Follow-up to #4126: a standalone V2 remote keeps working when its V3
    /// probe errors, but the SAME upstream as a virtual repository's member was
    /// skipped: `remote_member_v2_entries` propagated the probe error, so the
    /// member vanished from the virtual's V2 feed.
    #[tokio::test]
    async fn v2_feed_of_a_virtual_repo_lists_a_v2_member_whose_index_errors() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = v2_upstream_whose_index_errors("erroringpkg", "2.0.0", 503).await;
        let (member_id, member_dir) =
            link_remote_member(&fx, format!("{}/api/v2", upstream.uri()), 1).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!("/{}/v2/Search()?searchTerm=''", fx.repo_key)),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let feed = String::from_utf8_lossy(&body);
        assert!(
            feed.contains("erroringpkg"),
            "a V2 member whose index.json answers 503 must still be listed: {feed}"
        );
    }

    /// The download half: a V2 client that sees the package must be able to
    /// fetch it. `virtual_member_download` fetched remote members the V3 way,
    /// so the same probe error skipped the member and the download 404'd.
    #[tokio::test]
    async fn v2_download_from_a_virtual_repo_reaches_a_v2_member_whose_index_errors() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = v2_upstream_whose_index_errors("erroringpkg", "2.0.0", 403).await;
        mount_v2_package_bytes(&upstream, "erroringpkg", "2.0.0", b"v2 member bytes").await;
        let (member_id, member_dir) =
            link_remote_member(&fx, format!("{}/api/v2", upstream.uri()), 1).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!("/{}/v2/package/erroringpkg/2.0.0", fx.repo_key)),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        assert_eq!(
            status,
            StatusCode::OK,
            "the V2 download must reach the member: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(&body[..], b"v2 member bytes");
    }

    /// A V2 upstream whose `index.json` errors only after `delay`, i.e. a host
    /// that is slow to answer or does not answer before the proxy gives up.
    async fn v2_upstream_whose_index_errors_slowly(
        package_id: &str,
        version: &str,
        status: u16,
        delay: std::time::Duration,
    ) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let upstream = v2_only_upstream(package_id, version).await;
        Mock::given(method("GET"))
            .and(path("/api/v2/index.json"))
            .respond_with(ResponseTemplate::new(status).set_delay(delay))
            .mount(&upstream)
            .await;
        upstream
    }

    /// Well past `MEMBER_PROBE_ANSWER_BUDGET`'s test value (3 s), which in turn
    /// sits far above a fast local answer (milliseconds), so a slow CI runner
    /// cannot push a fast probe over the budget.
    const SLOW_PROBE: std::time::Duration = std::time::Duration::from_secs(4);

    /// Every path the upstream was asked for, in order.
    async fn requested_paths(upstream: &wiremock::MockServer) -> Vec<String> {
        upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect()
    }

    /// #4327, how it could break: the proxy reports "never answered" the same
    /// way as "answered 403", and it waits 60 s before giving up. Falling back
    /// after a probe that failed SLOWLY would pay that wait a second time for
    /// every V2 request through the virtual repository, since members are
    /// asked one after another. A slowly failing member is skipped as before,
    /// and its upstream is not asked again.
    #[tokio::test]
    async fn v2_feed_skips_a_member_whose_index_fails_slowly_without_asking_again() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream =
            v2_upstream_whose_index_errors_slowly("slowpkg", "2.0.0", 503, SLOW_PROBE).await;
        let (member_id, member_dir) =
            link_remote_member(&fx, format!("{}/api/v2", upstream.uri()), 1).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!("/{}/v2/Search()?searchTerm=''", fx.repo_key)),
        )
        .await;
        let paths = requested_paths(&upstream).await;

        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "the feed still answers");
        assert!(
            !String::from_utf8_lossy(&body).contains("slowpkg"),
            "a member that did not answer in time is skipped"
        );
        assert_eq!(
            paths,
            vec!["/api/v2/index.json".to_string()],
            "the upstream must not be asked a second time"
        );
    }

    /// The download half of the same rule.
    #[tokio::test]
    async fn v2_download_skips_a_member_whose_index_fails_slowly_without_asking_again() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream =
            v2_upstream_whose_index_errors_slowly("slowpkg", "2.0.0", 403, SLOW_PROBE).await;
        mount_v2_package_bytes(&upstream, "slowpkg", "2.0.0", b"slow member bytes").await;
        let (member_id, member_dir) =
            link_remote_member(&fx, format!("{}/api/v2", upstream.uri()), 1).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, _body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!("/{}/v2/package/slowpkg/2.0.0", fx.repo_key)),
        )
        .await;
        let paths = requested_paths(&upstream).await;

        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        assert_ne!(status, StatusCode::OK, "the member is skipped");
        assert_eq!(
            paths,
            vec!["/api/v2/index.json".to_string()],
            "the upstream must not be asked a second time"
        );
    }

    /// The budget applies to virtual members ONLY. A standalone V2 remote
    /// keeps falling back after a slow probe too: before #4126 it never probed
    /// at all, so a slow `index.json` must not start failing it.
    #[tokio::test]
    async fn standalone_v2_remote_still_falls_back_after_a_slow_probe() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream =
            v2_upstream_whose_index_errors_slowly("slowpkg", "2.0.0", 503, SLOW_PROBE).await;
        mount_v2_package_bytes(&upstream, "slowpkg", "2.0.0", b"standalone bytes").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/api/v2", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set upstream");

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let (status, body) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!("/{}/v2/package/slowpkg/2.0.0", fx.repo_key)),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "standalone keeps its pass-through");
        assert_eq!(&body[..], b"standalone bytes");
    }

    /// #4328 review: `id` and `version` arrive DECODED from the route, so a `?`
    /// in them was pasted into the upstream URL as the start of a query string,
    /// and the upstream was asked for a different path. Reachable through a
    /// virtual repository since this PR. Only the correctly encoded path is
    /// mounted, so a raw `?` misses it and the download fails.
    #[tokio::test]
    async fn v2_download_through_a_virtual_encodes_the_id_for_a_v2_member() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        // No `index.json` mounted: it 404s, so the member is a V2 upstream.
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/v2/package/a%3Fb/1.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"encoded".as_slice()))
            .mount(&upstream)
            .await;
        let (member_id, member_dir) =
            link_remote_member(&fx, format!("{}/api/v2", upstream.uri()), 1).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state.clone(), auth),
            tdh::get(format!("/{}/v2/package/a%3Fb/1.0.0", fx.repo_key)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert!(requested_paths(&upstream).await.is_empty());
        let response = proxy_v2_download(
            &state,
            state.proxy_service.as_deref().unwrap(),
            member_id,
            "encoded-member",
            &format!("{}/api/v2", upstream.uri()),
            ("a?b", "1.0.0"),
            ProbeFallback::IfAnsweredQuickly,
            None,
            &Default::default(),
        )
        .await
        .expect("encoded helper download");
        let (status, body, _) = tdh::collect_response(response).await;
        let queries: Vec<String> = upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .filter_map(|r| r.url.query().map(str::to_string))
            .collect();

        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        assert!(
            queries.is_empty(),
            "no query string may be smuggled in: {queries:?}"
        );
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(&body[..], b"encoded");
    }

    /// The same for a member that answers V3: the V2 download is served from
    /// its PackageBaseAddress, where every path segment is encoded too.
    #[tokio::test]
    async fn v2_download_through_a_virtual_encodes_the_id_for_a_v3_member() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let index = serde_json::json!({
            "version": "3.0.0",
            "resources": [
                {"@id": format!("{}/flat/", upstream.uri()), "@type": "PackageBaseAddress/3.0.0"},
            ],
        });
        Mock::given(method("GET"))
            .and(path("/v3/index.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(index.to_string()),
            )
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/flat/a%3Fb/1.0.0/a%3Fb.1.0.0.nupkg"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"encoded v3".as_slice()))
            .mount(&upstream)
            .await;
        let (member_id, member_dir) =
            link_remote_member(&fx, format!("{}/v3/index.json", upstream.uri()), 1).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state.clone(), auth),
            tdh::get(format!("/{}/v2/package/a%3Fb/1.0.0", fx.repo_key)),
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert!(requested_paths(&upstream).await.is_empty());
        let response = proxy_v2_download(
            &state,
            state.proxy_service.as_deref().unwrap(),
            member_id,
            "encoded-member",
            &format!("{}/v3/index.json", upstream.uri()),
            ("a?b", "1.0.0"),
            ProbeFallback::IfAnsweredQuickly,
            None,
            &Default::default(),
        )
        .await
        .expect("encoded helper download");
        let (status, body, _) = tdh::collect_response(response).await;

        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(&body[..], b"encoded v3");
    }

    /// The V3 surface keeps refusing to downgrade on a probe error (#4126): a
    /// transient failure of a real V3 feed must not be answered from V2 paths
    /// it does not serve. Pinned so the V2 fix cannot widen it.
    #[tokio::test]
    async fn v3_download_from_a_virtual_repo_does_not_downgrade_on_a_probe_error() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = v2_upstream_whose_index_errors("erroringpkg", "2.0.0", 503).await;
        mount_v2_package_bytes(&upstream, "erroringpkg", "2.0.0", b"v2 member bytes").await;
        let (member_id, member_dir) =
            link_remote_member(&fx, format!("{}/api/v2", upstream.uri()), 1).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!(
                "/{}/v3/flatcontainer/erroringpkg/2.0.0/erroringpkg.2.0.0.nupkg",
                fx.repo_key
            )),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;

        assert_ne!(
            status,
            StatusCode::OK,
            "the V3 surface must not fall back to V2 on a probe error: {}",
            String::from_utf8_lossy(&body)
        );
    }

    /// A V2-only REMOTE repository (not a member): every V3 leg must answer.
    #[tokio::test]
    async fn v3_surface_serves_a_v2_only_remote_repository() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        const NUPKG: &[u8] = b"v2 upstream nupkg bytes";

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = v2_only_upstream("remotepkg", "2.0.0").await;
        Mock::given(method("GET"))
            .and(path("/api/v2/package/remotepkg/2.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(NUPKG))
            .mount(&upstream)
            .await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/api/v2", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set upstream");

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let app = || tdh::router_anon(super::router(), state.clone());

        let (versions_status, versions_body) = tdh::send(
            app(),
            tdh::get(format!(
                "/{}/v3/flatcontainer/remotepkg/index.json",
                fx.repo_key
            )),
        )
        .await;
        let (reg_status, reg_body) = tdh::send(
            app(),
            tdh::get(format!(
                "/{}/v3/registration/remotepkg/index.json",
                fx.repo_key
            )),
        )
        .await;
        let (download_status, download_body) = tdh::send(
            app(),
            tdh::get(format!(
                "/{}/v3/flatcontainer/remotepkg/2.0.0/remotepkg.2.0.0.nupkg",
                fx.repo_key
            )),
        )
        .await;
        let (search_status, search_body) = tdh::send(
            app(),
            tdh::get(format!("/{}/v3/search?q=remote", fx.repo_key)),
        )
        .await;
        fx.teardown().await;

        assert_eq!(versions_status, StatusCode::OK, "version list");
        let versions: serde_json::Value = serde_json::from_slice(&versions_body).unwrap();
        assert_eq!(versions["versions"], serde_json::json!(["2.0.0"]));

        assert_eq!(reg_status, StatusCode::OK, "registration index");
        let reg: serde_json::Value = serde_json::from_slice(&reg_body).unwrap();
        let leaf = &reg["items"][0]["items"][0];
        assert_eq!(leaf["catalogEntry"]["version"], "2.0.0");
        assert!(
            leaf["packageContent"].as_str().is_some_and(
                |url| url.contains(&format!("/nuget/{}/v3/flatcontainer/", fx.repo_key))
            ),
            "packageContent must resolve through AK: {leaf}"
        );

        assert_eq!(download_status, StatusCode::OK, "download");
        assert_eq!(&download_body[..], NUPKG);

        assert_eq!(search_status, StatusCode::OK, "search");
        let search: serde_json::Value = serde_json::from_slice(&search_body).unwrap();
        assert_eq!(search["data"][0]["id"], "remotepkg");
        assert_eq!(search["data"][0]["version"], "2.0.0");
    }

    /// The mirror direction: a V2/Chocolatey client against a remote
    /// repository whose upstream is V3-only. The OData verbs used to be
    /// proxied verbatim to a feed that serves no OData, so every one 404'd.
    #[tokio::test]
    async fn v2_surface_serves_a_v3_only_remote_repository() {
        use wiremock::matchers::{method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const NUPKG: &[u8] = b"v3 upstream nupkg bytes";

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let index = serde_json::json!({
            "version": "3.0.0",
            "resources": [
                {"@id": format!("{}/flat/", upstream.uri()), "@type": "PackageBaseAddress/3.0.0"},
                {"@id": format!("{}/query", upstream.uri()), "@type": "SearchQueryService"},
            ],
        });
        Mock::given(method("GET"))
            .and(path("/v3/index.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(index.to_string()),
            )
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/flat/v3pkg/index.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(
                        serde_json::json!({"versions": ["1.0.0", "2.0.0"]}).to_string(),
                    ),
            )
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/flat/v3pkg/2.0.0/v3pkg.2.0.0.nupkg"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(NUPKG))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/query"))
            .and(query_param("q", "v3pkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(
                        serde_json::json!({
                            "totalHits": 1,
                            "data": [{"id": "V3Pkg", "version": "2.0.0", "description": "from v3"}],
                        })
                        .to_string(),
                    ),
            )
            .mount(&upstream)
            .await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set upstream");

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let app = || tdh::router_anon(super::router(), state.clone());

        let (by_id_status, by_id_body) = tdh::send(
            app(),
            tdh::get(format!("/{}/v2/FindPackagesById()?id='v3pkg'", fx.repo_key)),
        )
        .await;
        let (search_status, search_body) = tdh::send(
            app(),
            tdh::get(format!("/{}/v2/Search()?searchTerm='v3pkg'", fx.repo_key)),
        )
        .await;
        let (packages_status, packages_body) = tdh::send(
            app(),
            tdh::get(format!(
                "/{}/v2/Packages(Id='v3pkg',Version='2.0.0')",
                fx.repo_key
            )),
        )
        .await;
        let (download_status, download_body) = tdh::send(
            app(),
            tdh::get(format!("/{}/v2/package/v3pkg/2.0.0", fx.repo_key)),
        )
        .await;
        fx.teardown().await;

        assert_eq!(by_id_status, StatusCode::OK, "FindPackagesById");
        let by_id = String::from_utf8_lossy(&by_id_body);
        assert!(by_id.contains("<d:Version>1.0.0</d:Version>"), "{by_id}");
        assert!(by_id.contains("<d:Version>2.0.0</d:Version>"), "{by_id}");

        assert_eq!(search_status, StatusCode::OK, "Search");
        let search = String::from_utf8_lossy(&search_body);
        assert!(search.contains("V3Pkg"), "{search}");
        assert!(search.contains("from v3"), "{search}");

        assert_eq!(packages_status, StatusCode::OK, "Packages(Id,Version)");
        let packages = String::from_utf8_lossy(&packages_body);
        assert!(
            packages.contains("<d:Version>2.0.0</d:Version>"),
            "{packages}"
        );
        assert!(
            !packages.contains("<d:Version>1.0.0</d:Version>"),
            "a keyed lookup returns only the version asked for: {packages}"
        );

        assert_eq!(download_status, StatusCode::OK, "download");
        assert_eq!(&download_body[..], NUPKG);
    }

    /// A transient upstream failure must NOT be read as "this feed is V2": a
    /// 5xx on the service index has to surface, or a brief outage would
    /// re-interpret a V3 feed and 404 every package on it.
    #[tokio::test]
    async fn a_failing_service_index_is_not_downgraded_to_v2() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v3/index.json"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&upstream)
            .await;
        // The V2 verbs exist but must never be reached.
        let v2_probe = Mock::given(method("GET"))
            .and(path("/FindPackagesById()"))
            .respond_with(ResponseTemplate::new(200).set_body_string("<feed/>"))
            .expect(0);
        upstream.register(v2_probe).await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set upstream");

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let (status, _) = tdh::send(
            tdh::router_anon(super::router(), state),
            tdh::get(format!(
                "/{}/v3/flatcontainer/remotepkg/index.json",
                fx.repo_key
            )),
        )
        .await;
        drop(upstream);
        fx.teardown().await;

        assert_ne!(
            status,
            StatusCode::OK,
            "a 5xx service index must not resolve as a V2 feed"
        );
    }

    /// The V2 surface over a V2 upstream must not depend on the V3 probe. A
    /// Chocolatey-style server that answers `index.json` with something other
    /// than 404 (here 503; 400, 401 and 403 are as common) worked before
    /// #4122 because the V2 routes never asked for it. A probe error on the V2
    /// surface falls back to the verbatim pass-through instead of failing
    /// every query and download.
    #[tokio::test]
    async fn v2_surface_over_a_v2_upstream_survives_a_failing_v3_probe() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        const NUPKG: &[u8] = b"v2 upstream nupkg bytes";

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = v2_only_upstream("v2pkg", "2.0.0").await;
        mount_v2_package_bytes(&upstream, "v2pkg", "2.0.0", NUPKG).await;
        Mock::given(method("GET"))
            .and(path("/api/v2/index.json"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&upstream)
            .await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/api/v2", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set upstream");

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let app = || tdh::router_anon(super::router(), state.clone());

        let (by_id_status, by_id_body) = tdh::send(
            app(),
            tdh::get(format!("/{}/v2/FindPackagesById()?id='v2pkg'", fx.repo_key)),
        )
        .await;
        let (download_status, download_body) = tdh::send(
            app(),
            tdh::get(format!("/{}/v2/package/v2pkg/2.0.0", fx.repo_key)),
        )
        .await;
        let probed = upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .any(|r| r.url.path() == "/api/v2/index.json");
        fx.teardown().await;

        assert!(probed, "the fixture must exercise a failing probe");
        assert_eq!(by_id_status, StatusCode::OK, "FindPackagesById");
        let by_id = String::from_utf8_lossy(&by_id_body);
        assert!(by_id.contains("<d:Version>2.0.0</d:Version>"), "{by_id}");
        assert_eq!(download_status, StatusCode::OK, "download");
        assert_eq!(&download_body[..], NUPKG);
    }

    /// A member whose upstream only speaks V2 must still answer the V3 version
    /// list: discovery used to demand a JSON service index, and a V2 feed has
    /// none, so the member contributed nothing (#4122).
    #[tokio::test]
    async fn v3_version_list_includes_a_v2_only_member() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = v2_only_upstream("remotepkg", "2.0.0").await;
        let (remote_id, remote_dir) =
            link_remote_member(&fx, format!("{}/api/v2", upstream.uri()), 1).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!(
                "/{}/v3/flatcontainer/remotepkg/index.json",
                fx.repo_key
            )),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
        fx.teardown().await;

        assert_eq!(
            status,
            StatusCode::OK,
            "a V2-only member must still answer the V3 version list: {}",
            String::from_utf8_lossy(&body)
        );
    }

    /// An upstream serving a V3 service index plus a flat-container version
    /// list for `package_id`.
    async fn upstream_with_versions(package_id: &str, versions: &[&str]) -> wiremock::MockServer {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let upstream = MockServer::start().await;
        let index = serde_json::json!({
            "version": "3.0.0",
            "resources": [
                {"@id": format!("{}/reg/", upstream.uri()), "@type": "RegistrationsBaseUrl"},
                {"@id": format!("{}/flat/", upstream.uri()), "@type": "PackageBaseAddress/3.0.0"},
            ],
        });
        Mock::given(method("GET"))
            .and(path("/v3/index.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(index.to_string()),
            )
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(format!("/flat/{package_id}/index.json")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(serde_json::json!({ "versions": versions }).to_string()),
            )
            .mount(&upstream)
            .await;
        upstream
    }

    /// Mount a V3 registration index on `upstream` whose single page INLINES a
    /// leaf per version, which is the shape nuget.org serves for a package
    /// small enough not to be paginated.
    async fn mount_inline_registration(
        upstream: &wiremock::MockServer,
        package_id: &str,
        versions: &[&str],
    ) {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        let leaves: Vec<serde_json::Value> = versions
            .iter()
            .map(|version| {
                serde_json::json!({
                    "@id": format!("{}/reg/{package_id}/{version}.json", upstream.uri()),
                    "catalogEntry": {
                        "id": package_id,
                        "version": version,
                        "packageContent": format!(
                            "{}/flat/{package_id}/{version}/{package_id}.{version}.nupkg",
                            upstream.uri()
                        ),
                    },
                })
            })
            .collect();
        let document = serde_json::json!({
            "@id": format!("{}/reg/{package_id}/index.json", upstream.uri()),
            "count": 1,
            "items": [{
                "@id": format!("{}/reg/{package_id}/index.json#page/0", upstream.uri()),
                "count": leaves.len(),
                "lower": versions.first().copied().unwrap_or_default(),
                "upper": versions.last().copied().unwrap_or_default(),
                "items": leaves,
            }],
        });
        Mock::given(method("GET"))
            .and(path(format!("/reg/{package_id}/index.json")))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(document.to_string()),
            )
            .mount(upstream)
            .await;
    }

    async fn seed_local_version(
        pool: &sqlx::PgPool,
        member_id: uuid::Uuid,
        name: &str,
        version: &str,
        uploaded_by: uuid::Uuid,
    ) {
        sqlx::query(
            "INSERT INTO artifacts ( \
                 repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, uploaded_by \
             ) VALUES ($1, $2, $3, $4, 4, $5, 'application/octet-stream', $2, $6)",
        )
        .bind(member_id)
        .bind(format!("{name}/{version}/{name}.{version}.nupkg"))
        .bind(name)
        .bind(version)
        .bind(format!("seed-{name}-{version}"))
        .bind(uploaded_by)
        .execute(pool)
        .await
        .expect("seed member artifact row");
    }

    /// A hosted member that holds the coordinate must serve it, even when a
    /// remote member publishes the same one. Every remote member used to be
    /// asked first, so the hosted member's bytes were unreachable.
    #[tokio::test]
    async fn virtual_download_prefers_a_hosted_member_over_a_remote_one() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        const HOSTED_BYTES: &[u8] = b"hosted member nupkg";
        const UPSTREAM_BYTES: &[u8] = b"upstream nupkg";

        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = upstream_with_versions("sharedpkg", &["1.0.0"]).await;
        Mock::given(method("GET"))
            .and(path("/flat/sharedpkg/1.0.0/sharedpkg.1.0.0.nupkg"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(UPSTREAM_BYTES))
            .mount(&upstream)
            .await;

        let (hosted_id, _hosted_key, hosted_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        let (remote_id, _remote_key, remote_dir) =
            tdh::create_repo(&fx.pool, "remote", "nuget").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(remote_id)
            .execute(&fx.pool)
            .await
            .expect("set member upstream");
        tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, 1).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, remote_id, 2).await;
        tdh::grant_repo_access(&fx.pool, hosted_id, fx.user_id).await;
        tdh::grant_repo_access(&fx.pool, remote_id, fx.user_id).await;
        seed_local_version(&fx.pool, hosted_id, "sharedpkg", "1.0.0", fx.user_id).await;
        let blob = hosted_dir.join("sharedpkg/1.0.0/sharedpkg.1.0.0.nupkg");
        std::fs::create_dir_all(blob.parent().unwrap()).expect("member blob dir");
        std::fs::write(&blob, HOSTED_BYTES).expect("member blob");

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!(
                "/{}/v3/flatcontainer/sharedpkg/1.0.0/sharedpkg.1.0.0.nupkg",
                fx.repo_key
            )),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            &body[..],
            HOSTED_BYTES,
            "the higher-priority hosted member must serve the coordinate it holds"
        );
    }

    /// #5574: a higher-priority Remote member that cannot answer (its upstream
    /// is down) or refuses the coordinate (an upstream 403) must not end the
    /// walk: a later hosted member that holds the coordinate still serves it.
    #[tokio::test]
    async fn virtual_download_skips_a_failing_remote_for_a_hosted_member_5574() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const HOSTED_BYTES: &[u8] = b"hosted member nupkg 5574";

        for upstream_status in [503u16, 403] {
            let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
                return;
            };
            let upstream = MockServer::start().await;
            Mock::given(any())
                .respond_with(ResponseTemplate::new(upstream_status))
                .mount(&upstream)
                .await;

            let (remote_id, _remote_key, remote_dir) =
                tdh::create_repo(&fx.pool, "remote", "nuget").await;
            let (hosted_id, _hosted_key, hosted_dir) =
                tdh::create_repo(&fx.pool, "local", "nuget").await;
            sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
                .bind(format!("{}/v3/index.json", upstream.uri()))
                .bind(remote_id)
                .execute(&fx.pool)
                .await
                .expect("set member upstream");
            tdh::link_virtual_member(&fx.pool, fx.repo_id, remote_id, 1).await;
            tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, 2).await;
            tdh::grant_repo_access(&fx.pool, remote_id, fx.user_id).await;
            tdh::grant_repo_access(&fx.pool, hosted_id, fx.user_id).await;
            seed_local_version(&fx.pool, hosted_id, "pkg5574", "1.0.0", fx.user_id).await;
            let blob = hosted_dir.join("pkg5574/1.0.0/pkg5574.1.0.0.nupkg");
            std::fs::create_dir_all(blob.parent().unwrap()).expect("member blob dir");
            std::fs::write(&blob, HOSTED_BYTES).expect("member blob");

            let storage_path = fx.storage_dir.to_str().unwrap().to_string();
            let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
            let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
            let auth = tdh::make_auth(fx.user_id, &fx.username);
            let (status, body) = tdh::send(
                tdh::router_with_auth(super::router(), state, auth),
                tdh::get(format!(
                    "/{}/v3/flatcontainer/pkg5574/1.0.0/pkg5574.1.0.0.nupkg",
                    fx.repo_key
                )),
            )
            .await;

            tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
            tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
            fx.teardown().await;

            assert_eq!(
                status,
                StatusCode::OK,
                "upstream {upstream_status}: the hosted member must still serve"
            );
            assert_eq!(&body[..], HOSTED_BYTES, "upstream {upstream_status}");
        }
    }

    /// #5574 (#6252): a hosted member whose stored package cannot be read is an
    /// unavailable member, not a miss. A later Remote member that has the
    /// coordinate still serves it.
    #[tokio::test]
    async fn virtual_download_passes_an_unreadable_hosted_member_for_a_remote_5574() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        const UPSTREAM_BYTES: &[u8] = b"upstream nupkg 5574";

        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = upstream_with_versions("pkg5574h", &["1.0.0"]).await;
        Mock::given(method("GET"))
            .and(path("/flat/pkg5574h/1.0.0/pkg5574h.1.0.0.nupkg"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(UPSTREAM_BYTES))
            .mount(&upstream)
            .await;

        let (hosted_id, _hosted_key, hosted_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        let (remote_id, _remote_key, remote_dir) =
            tdh::create_repo(&fx.pool, "remote", "nuget").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(remote_id)
            .execute(&fx.pool)
            .await
            .expect("set member upstream");
        tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, 1).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, remote_id, 2).await;
        tdh::grant_repo_access(&fx.pool, hosted_id, fx.user_id).await;
        tdh::grant_repo_access(&fx.pool, remote_id, fx.user_id).await;
        // The row exists but no object is stored under its key: every read of
        // the bytes fails, as on a storage outage.
        seed_local_version(&fx.pool, hosted_id, "pkg5574h", "1.0.0", fx.user_id).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!(
                "/{}/v3/flatcontainer/pkg5574h/1.0.0/pkg5574h.1.0.0.nupkg",
                fx.repo_key
            )),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "the Remote member must still serve");
        assert_eq!(&body[..], UPSTREAM_BYTES);
    }

    /// #5574 (#6252): when the only member that has the coordinate is a hosted
    /// member whose storage fails, nothing serves, and the walk answers a
    /// retryable 503 instead of the 404 a client caches. A missing row is
    /// still a plain 404.
    #[tokio::test]
    async fn virtual_download_503s_when_only_an_unreadable_hosted_member_has_it_5574() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let (hosted_id, _hosted_key, hosted_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, 1).await;
        tdh::grant_repo_access(&fx.pool, hosted_id, fx.user_id).await;
        seed_local_version(&fx.pool, hosted_id, "pkg5574u", "1.0.0", fx.user_id).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let send = || {
            tdh::send(
                tdh::router_with_auth(super::router(), state.clone(), auth.clone()),
                tdh::get(format!(
                    "/{}/v3/flatcontainer/pkg5574u/1.0.0/pkg5574u.1.0.0.nupkg",
                    fx.repo_key
                )),
            )
        };
        let (unreadable, _) = send().await;
        sqlx::query("DELETE FROM artifacts WHERE repository_id = $1")
            .bind(hosted_id)
            .execute(&fx.pool)
            .await
            .expect("drop the hosted row");
        let (missing, _) = send().await;

        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        fx.teardown().await;

        assert_eq!(
            (unreadable, missing),
            (StatusCode::SERVICE_UNAVAILABLE, StatusCode::NOT_FOUND),
            "a hosted member's storage fault must answer 503, a missing row 404"
        );
    }

    /// A virtual must resolve imported mixed-case names in both URL spellings (#5147).
    #[tokio::test]
    async fn virtual_download_resolves_mixed_case_stored_name_5147() {
        use sha2::{Digest, Sha256};

        const BYTES: &[u8] = b"imported nupkg";
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let (member_id, _member_key, member_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, member_id, 1).await;
        tdh::grant_repo_access(&fx.pool, member_id, fx.user_id).await;
        seed_local_version(&fx.pool, member_id, "Foo.Bar", "1.0.2", fx.user_id).await;
        sqlx::query(
            "UPDATE artifacts SET checksum_sha256 = $1, size_bytes = $2 WHERE repository_id = $3",
        )
        .bind(format!("{:x}", Sha256::digest(BYTES)))
        .bind(BYTES.len() as i64)
        .bind(member_id)
        .execute(&fx.pool)
        .await
        .expect("record real package checksum");
        let blob = member_dir.join("Foo.Bar/1.0.2/Foo.Bar.1.0.2.nupkg");
        std::fs::create_dir_all(blob.parent().unwrap()).expect("member blob dir");
        std::fs::write(&blob, BYTES).expect("member blob");

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let app = tdh::router_with_auth(super::router(), state, auth);
        for name in ["foo.bar", "Foo.Bar"] {
            let (status, body) = tdh::send(
                app.clone(),
                tdh::get(format!(
                    "/{}/v3/flatcontainer/{name}/1.0.2/{name}.1.0.2.nupkg",
                    fx.repo_key
                )),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "client spelling {name}");
            assert_eq!(&body[..], BYTES);
        }
        let (status, _) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/v3/flatcontainer/foo.bar/9.9.9/foo.bar.9.9.9.nupkg",
                fx.repo_key
            )),
        )
        .await;
        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// The reported topology: a private hosted member and a remote member, both
    /// holding the same package id. The flat-container version list must carry
    /// both members' versions — it returned the hosted member's only, so
    /// restoring a version that exists solely upstream failed for every package
    /// the private repository also happened to publish.
    #[tokio::test]
    async fn virtual_version_list_merges_hosted_and_remote_members() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = upstream_with_versions("sharedpkg", &["2.0.0", "3.0.0"]).await;

        let (hosted_id, _hosted_key, hosted_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        let (remote_id, _remote_key, remote_dir) =
            tdh::create_repo(&fx.pool, "remote", "nuget").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(remote_id)
            .execute(&fx.pool)
            .await
            .expect("set member upstream");
        tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, 1).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, remote_id, 2).await;
        tdh::grant_repo_access(&fx.pool, hosted_id, fx.user_id).await;
        tdh::grant_repo_access(&fx.pool, remote_id, fx.user_id).await;
        seed_local_version(&fx.pool, hosted_id, "sharedpkg", "1.0.0", fx.user_id).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let app = tdh::router_with_auth(super::router(), state, auth);
        let (status, body) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/v3/flatcontainer/sharedpkg/index.json",
                fx.repo_key
            )),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("version list JSON");
        assert_eq!(
            json["versions"],
            serde_json::json!(["1.0.0", "2.0.0", "3.0.0"])
        );
    }

    /// The other half of the reported topology, and the one `dotnet restore`
    /// reads the version's URLs out of: the registration index must carry every
    /// member's leaves, ordered by version, with each upstream leaf's
    /// `packageContent` rebound onto the VIRTUAL repository so the version it
    /// advertises is actually downloadable through it.
    #[tokio::test]
    async fn virtual_registration_index_merges_hosted_and_remote_members() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = upstream_with_versions("sharedpkg", &["2.0.0", "3.0.0"]).await;
        mount_inline_registration(&upstream, "sharedpkg", &["2.0.0", "3.0.0"]).await;

        let (hosted_id, _hosted_key, hosted_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        let (remote_id, _remote_key, remote_dir) =
            tdh::create_repo(&fx.pool, "remote", "nuget").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(remote_id)
            .execute(&fx.pool)
            .await
            .expect("set member upstream");
        tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, 1).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, remote_id, 2).await;
        tdh::grant_repo_access(&fx.pool, hosted_id, fx.user_id).await;
        tdh::grant_repo_access(&fx.pool, remote_id, fx.user_id).await;
        seed_local_version(&fx.pool, hosted_id, "sharedpkg", "1.0.0", fx.user_id).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!(
                "/{}/v3/registration/sharedpkg/index.json",
                fx.repo_key
            )),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let json: serde_json::Value = serde_json::from_slice(&body).expect("registration JSON");
        let page = &json["items"][0];
        let versions: Vec<&str> = page["items"]
            .as_array()
            .expect("page leaves")
            .iter()
            .map(|leaf| leaf["catalogEntry"]["version"].as_str().expect("version"))
            .collect();
        assert_eq!(
            versions,
            ["1.0.0", "2.0.0", "3.0.0"],
            "the hosted member's version must not hide the remote member's; body={json}"
        );
        assert_eq!(page["lower"], "1.0.0");
        assert_eq!(page["upper"], "3.0.0");
        // `count` is the PAGE count at the top level and the LEAF count inside
        // a page, which is what the protocol specifies.
        assert_eq!(json["count"], 1);
        assert_eq!(page["count"], 3);
        let upstream_leaf = page["items"][2]["catalogEntry"]["packageContent"]
            .as_str()
            .expect("upstream leaf packageContent");
        assert!(
            upstream_leaf.contains(&format!("/nuget/{}/v3/flatcontainer/", fx.repo_key)),
            "an upstream leaf must be downloadable through the virtual repo, got {upstream_leaf}"
        );
        assert!(
            !upstream_leaf.starts_with(&upstream.uri()),
            "an upstream leaf must not point the client at the upstream host"
        );
    }

    /// The mirror of the priority test: a coordinate NO hosted member holds
    /// must still be served from a remote member. Resolving hosted members
    /// first must not turn the remote half of the virtual into a dead end.
    #[tokio::test]
    async fn virtual_download_falls_through_to_a_remote_member() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        const UPSTREAM_BYTES: &[u8] = b"upstream only nupkg";

        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = upstream_with_versions("remotepkg", &["1.0.0"]).await;
        Mock::given(method("GET"))
            .and(path("/flat/remotepkg/1.0.0/remotepkg.1.0.0.nupkg"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(UPSTREAM_BYTES))
            .mount(&upstream)
            .await;

        let (hosted_id, _hosted_key, hosted_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        let (remote_id, _remote_key, remote_dir) =
            tdh::create_repo(&fx.pool, "remote", "nuget").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(remote_id)
            .execute(&fx.pool)
            .await
            .expect("set member upstream");
        tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, 1).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, remote_id, 2).await;
        tdh::grant_repo_access(&fx.pool, hosted_id, fx.user_id).await;
        tdh::grant_repo_access(&fx.pool, remote_id, fx.user_id).await;
        // The hosted member holds a DIFFERENT package, so it is walked and
        // misses rather than being absent from the virtual.
        seed_local_version(&fx.pool, hosted_id, "otherpkg", "1.0.0", fx.user_id).await;

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!(
                "/{}/v3/flatcontainer/remotepkg/1.0.0/remotepkg.1.0.0.nupkg",
                fx.repo_key
            )),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], UPSTREAM_BYTES);
    }

    /// Priority is the CONFIGURED order, not "hosted before remote". The same
    /// topology as the test above with the priorities swapped must resolve the
    /// other way, or the fix for #3980 would merely mirror the inversion it
    /// removes.
    #[tokio::test]
    async fn virtual_download_honours_a_remote_member_at_a_higher_priority() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, ResponseTemplate};

        const HOSTED_BYTES: &[u8] = b"hosted member nupkg";
        const UPSTREAM_BYTES: &[u8] = b"upstream nupkg";

        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let upstream = upstream_with_versions("sharedpkg", &["1.0.0"]).await;
        Mock::given(method("GET"))
            .and(path("/flat/sharedpkg/1.0.0/sharedpkg.1.0.0.nupkg"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(UPSTREAM_BYTES))
            .mount(&upstream)
            .await;

        let (hosted_id, _hosted_key, hosted_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        let (remote_id, _remote_key, remote_dir) =
            tdh::create_repo(&fx.pool, "remote", "nuget").await;
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(remote_id)
            .execute(&fx.pool)
            .await
            .expect("set member upstream");
        tdh::link_virtual_member(&fx.pool, fx.repo_id, remote_id, 1).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, 2).await;
        tdh::grant_repo_access(&fx.pool, hosted_id, fx.user_id).await;
        tdh::grant_repo_access(&fx.pool, remote_id, fx.user_id).await;
        seed_local_version(&fx.pool, hosted_id, "sharedpkg", "1.0.0", fx.user_id).await;
        let blob = hosted_dir.join("sharedpkg/1.0.0/sharedpkg.1.0.0.nupkg");
        std::fs::create_dir_all(blob.parent().unwrap()).expect("member blob dir");
        std::fs::write(&blob, HOSTED_BYTES).expect("member blob");

        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        let (status, body) = tdh::send(
            tdh::router_with_auth(super::router(), state, auth),
            tdh::get(format!(
                "/{}/v3/flatcontainer/sharedpkg/1.0.0/sharedpkg.1.0.0.nupkg",
                fx.repo_key
            )),
        )
        .await;

        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            &body[..],
            UPSTREAM_BYTES,
            "the priority-1 remote member must serve the coordinate it holds"
        );
    }

    fn leaf(version: &str) -> serde_json::Value {
        serde_json::json!({"catalogEntry": {"version": version, "id": "pkg"}})
    }

    fn inline_page(versions: &[&str]) -> serde_json::Value {
        serde_json::json!({
            "items": [{ "items": versions.iter().copied().map(leaf).collect::<Vec<_>>() }],
        })
    }

    fn merged_versions(leaves: &[serde_json::Value]) -> Vec<String> {
        leaves
            .iter()
            .map(|l| l["catalogEntry"]["version"].as_str().unwrap().to_string())
            .collect()
    }

    #[test]
    fn merge_registration_leaves_orders_every_members_versions() {
        let (leaves, passthrough) = super::merge_registration_leaves(
            vec![leaf("2.0.0")],
            &[inline_page(&["3.0.0", "1.0.0"])],
        );
        assert!(passthrough.is_empty());
        assert_eq!(merged_versions(&leaves), ["1.0.0", "2.0.0", "3.0.0"]);
    }

    #[test]
    fn merge_registration_leaves_keeps_the_local_leaf_for_a_shared_version() {
        let mut local = leaf("1.0.0");
        local["catalogEntry"]["description"] = serde_json::json!("local");
        let mut upstream = leaf("1.0.0");
        upstream["catalogEntry"]["description"] = serde_json::json!("upstream");
        let upstream_doc = serde_json::json!({"items": [{"items": [upstream, leaf("2.0.0")]}]});

        let (leaves, _) = super::merge_registration_leaves(vec![local], &[upstream_doc]);

        assert_eq!(merged_versions(&leaves), ["1.0.0", "2.0.0"]);
        assert_eq!(leaves[0]["catalogEntry"]["description"], "local");
    }

    /// A page that only REFERENCES its leaves by URL cannot be merged, so it is
    /// passed through as its own page exactly as the single-member proxy served
    /// it — dropping it would lose every version it covers.
    #[test]
    fn merge_registration_leaves_passes_a_url_only_page_through() {
        let url_only = serde_json::json!({
            "items": [{"@id": "https://upstream.example/reg/pkg/page/1.0.0/9.0.0.json"}],
        });

        let (leaves, passthrough) =
            super::merge_registration_leaves(vec![leaf("1.0.0")], &[url_only]);

        assert_eq!(merged_versions(&leaves), ["1.0.0"]);
        assert_eq!(passthrough.len(), 1);
        assert_eq!(
            passthrough[0]["@id"],
            "https://upstream.example/reg/pkg/page/1.0.0/9.0.0.json"
        );
    }
}

/// #3324 regression: a public Virtual NuGet repository must not launder a
/// PRIVATE member's `.nupkg` bytes to an anonymous caller over the legacy
/// V2 / Chocolatey protocol.
///
/// `GET /nuget/{virtual}/v2/package/{id}/{version}` reaches `v2_download`,
/// which resolved the artifact against `effective_local_repo_ids` — every
/// non-remote member, unfiltered — and `v2_odata` bound no auth extractor, so
/// the walk structurally could not filter. The V3 sibling
/// (`flatcontainer_download`) already filters through the caller-authorized
/// `resolve_virtual_download`; V2 now uses the same
/// `proxy_helpers::try_authorize_virtual_members` predicate via
/// `effective_local_repo_locations_for_caller`.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod virtual_member_authz_tests {
    use axum::http::StatusCode;
    use bytes::Bytes;

    use crate::api::handlers::test_db_helpers as tdh;

    /// Seed a member's package row. `v2_download` streams the bytes from the
    /// WINNING row's own repository storage location (#3329), so the blob is
    /// written under the MEMBER's `member_dir` at the row's `storage_key` —
    /// exactly where a push to that member would have placed it.
    pub(super) async fn seed_member_nupkg(
        pool: &sqlx::PgPool,
        member_id: uuid::Uuid,
        member_dir: &std::path::Path,
        name: &str,
        version: &str,
        content: &[u8],
        uploaded_by: uuid::Uuid,
    ) {
        let storage_key = format!("{name}/{version}/{name}.{version}.nupkg");
        sqlx::query(
            "INSERT INTO artifacts ( \
                 repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, uploaded_by \
             ) VALUES ($1, $2, $3, $4, $5, $6, 'application/octet-stream', $2, $7)",
        )
        .bind(member_id)
        .bind(&storage_key)
        .bind(name)
        .bind(version)
        .bind(content.len() as i64)
        .bind(format!("seed-{name}"))
        .bind(uploaded_by)
        .execute(pool)
        .await
        .expect("seed member nupkg artifact row");
        let path = member_dir.join(&storage_key);
        std::fs::create_dir_all(path.parent().unwrap()).expect("member nupkg dir");
        std::fs::write(path, content).expect("seed member nupkg bytes");
    }

    /// #3329 regression (RED→GREEN): a virtual-member `.nupkg` lives under the
    /// MEMBER's storage location, and `v2_download` used to open storage at the
    /// PARENT's location instead — on the filesystem backend every
    /// virtual-member V2 download answered 500 "Storage error". The winning
    /// artifact row's `repository_id` must map back to that member's own
    /// location. Two members on distinct filesystem paths, package only in the
    /// second, prove the row→location mapping rather than "first member".
    #[tokio::test]
    async fn virtual_repo_v2_download_streams_member_bytes() {
        const MEMBER_BYTES: &[u8] = b"nuget member-rooted nupkg bytes #3329";

        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let (member_a_id, _member_a_key, member_a_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        let (member_b_id, _member_b_key, member_b_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, member_a_id, 1).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, member_b_id, 2).await;
        tdh::grant_repo_access(&fx.pool, member_a_id, fx.user_id).await;
        tdh::grant_repo_access(&fx.pool, member_b_id, fx.user_id).await;
        // The package exists ONLY in member B, on B's own storage path.
        seed_member_nupkg(
            &fx.pool,
            member_b_id,
            &member_b_dir,
            "memberpkg",
            "2.1.0",
            MEMBER_BYTES,
            fx.user_id,
        )
        .await;

        let uri = format!("/{}/v2/package/memberpkg/2.1.0", fx.repo_key);
        let (status, body) = tdh::send(fx.router_with_auth(super::router()), tdh::get(uri)).await;

        tdh::cleanup_member_repo(&fx.pool, member_a_id, &member_a_dir).await;
        tdh::cleanup_member_repo(&fx.pool, member_b_id, &member_b_dir).await;
        fx.teardown().await;

        assert_eq!(
            (status, body),
            (StatusCode::OK, Bytes::from_static(MEMBER_BYTES)),
            "a virtual-member V2 download must stream the member's bytes from \
             the member's own storage location (was 500 \"Storage error\" when \
             resolved against the parent's location)"
        );
    }

    /// Non-virtual regression guard for #3329: a hosted repository's V2
    /// download must keep resolving storage exactly as before — the
    /// (id, location) set degenerates to the URL repository itself.
    #[tokio::test]
    async fn hosted_v2_download_still_streams() {
        const HOSTED_BYTES: &[u8] = b"nuget hosted nupkg bytes";

        let Some(fx) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        seed_member_nupkg(
            &fx.pool,
            fx.repo_id,
            &fx.storage_dir,
            "hostedpkg",
            "1.2.3",
            HOSTED_BYTES,
            fx.user_id,
        )
        .await;

        let uri = format!("/{}/v2/package/hostedpkg/1.2.3", fx.repo_key);
        let (status, body) = tdh::send(fx.router_with_auth(super::router()), tdh::get(uri)).await;

        fx.teardown().await;

        assert_eq!(
            (status, body),
            (StatusCode::OK, Bytes::from_static(HOSTED_BYTES)),
            "a hosted (non-virtual) V2 download must remain byte-identical"
        );
    }

    #[tokio::test]
    async fn v2_package_download_does_not_leak_a_private_members_nupkg_to_anon() {
        const PRIVATE_BYTES: &[u8] = b"nuget PRIVATE member nupkg bytes";
        const PUBLIC_BYTES: &[u8] = b"nuget public member nupkg bytes";

        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let (private_id, _private_key, private_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        let (public_id, _public_key, public_dir) =
            tdh::create_repo(&fx.pool, "local", "nuget").await;
        sqlx::query("UPDATE repositories SET is_public = true WHERE id = $1")
            .bind(public_id)
            .execute(&fx.pool)
            .await
            .expect("publish public member");
        tdh::link_virtual_member(&fx.pool, fx.repo_id, private_id, 1).await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, public_id, 2).await;
        seed_member_nupkg(
            &fx.pool,
            private_id,
            &private_dir,
            "privpkg",
            "1.0.0",
            PRIVATE_BYTES,
            fx.user_id,
        )
        .await;
        seed_member_nupkg(
            &fx.pool,
            public_id,
            &public_dir,
            "pubpkg",
            "1.0.0",
            PUBLIC_BYTES,
            fx.user_id,
        )
        .await;
        // The fixture user holds a grant on the PRIVATE member (positive
        // control) — Fixture::setup already granted it the virtual parent.
        tdh::grant_repo_access(&fx.pool, private_id, fx.user_id).await;

        let uri_private = format!("/{}/v2/package/privpkg/1.0.0", fx.repo_key);
        let uri_public = format!("/{}/v2/package/pubpkg/1.0.0", fx.repo_key);

        let (anon_private_status, anon_private_body) = tdh::send(
            fx.router_anon(super::router()),
            tdh::get(uri_private.clone()),
        )
        .await;
        let (anon_public_status, anon_public_body) =
            tdh::send(fx.router_anon(super::router()), tdh::get(uri_public)).await;
        let (granted_status, granted_body) =
            tdh::send(fx.router_with_auth(super::router()), tdh::get(uri_private)).await;

        tdh::cleanup_member_repo(&fx.pool, private_id, &private_dir).await;
        tdh::cleanup_member_repo(&fx.pool, public_id, &public_dir).await;
        fx.teardown().await;

        assert_eq!(
            anon_private_status,
            StatusCode::NOT_FOUND,
            "an ANONYMOUS caller must not download a PRIVATE member's .nupkg \
             through a public Virtual parent over the V2 route — the filtered \
             member reads as not-found (never 500, never bytes); got body {:?}",
            String::from_utf8_lossy(&anon_private_body)
        );
        assert_eq!(
            (anon_public_status, anon_public_body),
            (StatusCode::OK, Bytes::from_static(PUBLIC_BYTES)),
            "a PUBLIC member's .nupkg must still be served anonymously through \
             the same virtual — the walk is filtered, not broken"
        );
        assert_eq!(
            (granted_status, granted_body),
            (StatusCode::OK, Bytes::from_static(PRIVATE_BYTES)),
            "the private member's granted principal must still download its \
             .nupkg through the virtual"
        );
    }
}

/// Remote version discovery (#3870): the version list, autocomplete and the
/// paginated registration pages a NuGet client follows to find versions it
/// has not restored yet. In-crate so the new-code coverage gate measures them.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod remote_discovery_tests {
    use axum::http::StatusCode;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::api::handlers::test_db_helpers as tdh;

    /// A V3 upstream whose service index advertises `resources`, each given as
    /// `(@type, path)` relative to the mock's own URI. An index is read as V3
    /// only when it advertises a registration or package base (#4122), so a
    /// fixture that needs V3 names one of them.
    async fn v3_upstream(resources: &[(&str, &str)]) -> MockServer {
        let upstream = MockServer::start().await;
        let resources: Vec<serde_json::Value> = resources
            .iter()
            .map(|(kind, rel)| {
                serde_json::json!({"@id": format!("{}{}", upstream.uri(), rel), "@type": kind})
            })
            .collect();
        Mock::given(method("GET"))
            .and(path("/v3/index.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"version": "3.0.0", "resources": resources})),
            )
            .mount(&upstream)
            .await;
        upstream
    }

    /// An upstream whose service index answers `status`.
    async fn failing_upstream(status: u16) -> MockServer {
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v3/index.json"))
            .respond_with(ResponseTemplate::new(status))
            .mount(&upstream)
            .await;
        upstream
    }

    async fn mount_json(upstream: &MockServer, at: &str, body: serde_json::Value) {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(upstream)
            .await;
    }

    async fn set_upstream(pool: &sqlx::PgPool, repo_id: uuid::Uuid, upstream: &MockServer) {
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(repo_id)
            .execute(pool)
            .await
            .expect("set upstream");
    }

    async fn seed_version(
        pool: &sqlx::PgPool,
        repo_id: uuid::Uuid,
        name: &str,
        version: &str,
        uploaded_by: uuid::Uuid,
    ) {
        sqlx::query(
            "INSERT INTO artifacts ( \
                 repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, uploaded_by \
             ) VALUES ($1, $2, $3, $4, 4, $5, 'application/octet-stream', $2, $6)",
        )
        .bind(repo_id)
        .bind(format!("{name}/{version}/{name}.{version}.nupkg"))
        .bind(name)
        .bind(version)
        .bind(format!("seed-{name}-{version}"))
        .bind(uploaded_by)
        .execute(pool)
        .await
        .expect("seed artifact row");
    }

    /// Link a member of `repo_type` into the fixture's virtual repository and
    /// grant the fixture user read access to it.
    async fn link_member(
        fx: &tdh::Fixture,
        repo_type: &str,
        upstream: Option<&MockServer>,
        priority: i32,
    ) -> (uuid::Uuid, std::path::PathBuf) {
        let (member_id, _key, dir) = tdh::create_repo(&fx.pool, repo_type, "nuget").await;
        if let Some(upstream) = upstream {
            set_upstream(&fx.pool, member_id, upstream).await;
        }
        tdh::link_virtual_member(&fx.pool, fx.repo_id, member_id, priority).await;
        tdh::grant_repo_access(&fx.pool, member_id, fx.user_id).await;
        (member_id, dir)
    }

    fn app(fx: &tdh::Fixture) -> axum::Router {
        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        let state = tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy);
        tdh::router_with_auth(
            super::router(),
            state,
            tdh::make_auth(fx.user_id, &fx.username),
        )
    }

    async fn get_json(app: &axum::Router, uri: String) -> (StatusCode, serde_json::Value) {
        let (status, body) = tdh::send(app.clone(), tdh::get(uri)).await;
        let json = serde_json::from_slice(&body).unwrap_or_else(|_| {
            serde_json::Value::String(String::from_utf8_lossy(&body).into_owned())
        });
        (status, json)
    }

    fn strings(value: &serde_json::Value, key: &str) -> Vec<String> {
        value[key]
            .as_array()
            .unwrap_or_else(|| panic!("`{key}` array missing: {value}"))
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect()
    }

    #[tokio::test]
    async fn service_index_advertises_autocomplete_and_registrations_3_6_0() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let (status, index) = get_json(&app(&fx), format!("/{}/v3/index.json", fx.repo_key)).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let types: Vec<&str> = index["resources"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|r| r["@type"].as_str())
            .collect();
        assert!(types.contains(&"SearchAutocompleteService"), "{types:?}");
        assert!(types.contains(&"RegistrationsBaseUrl/3.6.0"), "{types:?}");
    }

    /// A remote repository with a cached version must still list every
    /// upstream version, deduped case-insensitively against the cache.
    #[tokio::test]
    async fn remote_version_list_merges_upstream_versions_with_cached_rows() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = v3_upstream(&[("PackageBaseAddress/3.0.0", "/flat/")]).await;
        mount_json(
            &upstream,
            "/flat/newtonsoft.json/index.json",
            serde_json::json!({"versions": ["12.0.1", "13.0.1", "13.0.3", "14.0.0-Beta"]}),
        )
        .await;
        set_upstream(&fx.pool, fx.repo_id, &upstream).await;
        seed_version(
            &fx.pool,
            fx.repo_id,
            "newtonsoft.json",
            "13.0.1",
            fx.user_id,
        )
        .await;
        seed_version(
            &fx.pool,
            fx.repo_id,
            "newtonsoft.json",
            "14.0.0-beta",
            fx.user_id,
        )
        .await;

        let (status, body) = get_json(
            &app(&fx),
            format!(
                "/{}/v3/flatcontainer/newtonsoft.json/index.json",
                fx.repo_key
            ),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            strings(&body, "versions"),
            ["12.0.1", "13.0.1", "13.0.3", "14.0.0-beta"]
        );
    }

    /// An upstream failure must not fail a version list the cache can answer.
    #[tokio::test]
    async fn remote_version_list_keeps_cached_rows_when_upstream_fails() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = failing_upstream(500).await;
        set_upstream(&fx.pool, fx.repo_id, &upstream).await;
        seed_version(&fx.pool, fx.repo_id, "cached.only", "1.0.0", fx.user_id).await;

        let (status, body) = get_json(
            &app(&fx),
            format!("/{}/v3/flatcontainer/cached.only/index.json", fx.repo_key),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(strings(&body, "versions"), ["1.0.0"]);
    }

    /// An upstream that does not know the package leaves the cached list as is.
    #[tokio::test]
    async fn remote_version_list_keeps_cached_rows_when_upstream_lacks_the_package() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = v3_upstream(&[("PackageBaseAddress/3.0.0", "/flat/")]).await;
        set_upstream(&fx.pool, fx.repo_id, &upstream).await;
        seed_version(&fx.pool, fx.repo_id, "cached.only", "1.0.0", fx.user_id).await;

        let (status, body) = get_json(
            &app(&fx),
            format!("/{}/v3/flatcontainer/cached.only/index.json", fx.repo_key),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(strings(&body, "versions"), ["1.0.0"]);
    }

    #[tokio::test]
    async fn remote_autocomplete_lists_upstream_versions() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = v3_upstream(&[
            ("PackageBaseAddress/3.0.0", "/flat/"),
            ("SearchAutocompleteService", "/autocomplete"),
        ])
        .await;
        Mock::given(method("GET"))
            .and(path("/autocomplete"))
            .and(query_param("id", "Newtonsoft.Json"))
            .and(query_param("prerelease", "true"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "totalHits": 3,
                "data": ["12.0.1", "13.0.1", "13.0.3"],
            })))
            .mount(&upstream)
            .await;
        set_upstream(&fx.pool, fx.repo_id, &upstream).await;

        let (status, body) = get_json(
            &app(&fx),
            format!(
                "/{}/v3/autocomplete?id=Newtonsoft.Json&prerelease=true",
                fx.repo_key
            ),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(strings(&body, "data"), ["12.0.1", "13.0.1", "13.0.3"]);
        assert_eq!(body["totalHits"], 3);
    }

    /// `take` is forwarded upstream and enforced on the answer even when the
    /// upstream returns more; upstream's `totalHits` is passed through.
    #[tokio::test]
    async fn remote_autocomplete_honours_take() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = v3_upstream(&[
            ("PackageBaseAddress/3.0.0", "/flat/"),
            ("SearchAutocompleteService/3.0.0-rc", "/autocomplete"),
        ])
        .await;
        Mock::given(method("GET"))
            .and(path("/autocomplete"))
            .and(query_param("q", "serilog"))
            .and(query_param("skip", "0"))
            .and(query_param("take", "2"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "totalHits": 42,
                "data": ["Serilog", "Serilog.Sinks.Console", "Serilog.Sinks.File"],
            })))
            .mount(&upstream)
            .await;
        set_upstream(&fx.pool, fx.repo_id, &upstream).await;

        let (status, body) = get_json(
            &app(&fx),
            format!("/{}/v3/autocomplete?q=serilog&take=2", fx.repo_key),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(strings(&body, "data"), ["Serilog", "Serilog.Sinks.Console"]);
        assert_eq!(body["totalHits"], 42);
    }

    /// Autocomplete is optional in V3 and absent from V2: an upstream without
    /// it answers empty rather than 502, and is never asked.
    #[tokio::test]
    async fn remote_autocomplete_is_empty_without_an_upstream_service() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let app = app(&fx);
        let v3_without = v3_upstream(&[("PackageBaseAddress/3.0.0", "/flat/")]).await;
        set_upstream(&fx.pool, fx.repo_id, &v3_without).await;
        let (v3_status, v3_body) =
            get_json(&app, format!("/{}/v3/autocomplete?q=any", fx.repo_key)).await;

        // A V2 feed: the service index 404s.
        let v2 = MockServer::start().await;
        let (other_id, other_key, other_dir) = tdh::create_repo(&fx.pool, "remote", "nuget").await;
        tdh::grant_repo_access(&fx.pool, other_id, fx.user_id).await;
        set_upstream(&fx.pool, other_id, &v2).await;
        let (v2_status, v2_body) =
            get_json(&app, format!("/{other_key}/v3/autocomplete?id=Any.Package")).await;

        tdh::cleanup_member_repo(&fx.pool, other_id, &other_dir).await;
        fx.teardown().await;

        for (status, body) in [(v3_status, v3_body), (v2_status, v2_body)] {
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body, serde_json::json!({"totalHits": 0, "data": []}));
        }
    }

    /// A hosted repository answers both modes from its rows, paged by
    /// `skip`/`take`, with pre-release versions only on request.
    #[tokio::test]
    async fn local_autocomplete_lists_ids_and_versions() {
        let Some(fx) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        seed_version(&fx.pool, fx.repo_id, "Example.Package", "1.2.3", fx.user_id).await;
        seed_version(&fx.pool, fx.repo_id, "Example.Other", "1.0.0", fx.user_id).await;
        seed_version(
            &fx.pool,
            fx.repo_id,
            "Example.Other",
            "2.0.0-pre",
            fx.user_id,
        )
        .await;
        let app = app(&fx);
        let key = &fx.repo_key;

        let (_, all) = get_json(&app, format!("/{key}/v3/autocomplete?q=example")).await;
        let (_, first) = get_json(&app, format!("/{key}/v3/autocomplete?q=example&take=1")).await;
        let (_, second) = get_json(
            &app,
            format!("/{key}/v3/autocomplete?q=example&skip=1&take=1"),
        )
        .await;
        let (_, stable) = get_json(&app, format!("/{key}/v3/autocomplete?id=example.other")).await;
        let (_, pre) = get_json(
            &app,
            format!("/{key}/v3/autocomplete?id=Example.Other&prerelease=true"),
        )
        .await;
        fx.teardown().await;

        assert_eq!(strings(&all, "data"), ["Example.Other", "Example.Package"]);
        assert_eq!(strings(&first, "data"), ["Example.Other"]);
        assert_eq!(first["totalHits"], 2, "totalHits counts every match");
        assert_eq!(strings(&second, "data"), ["Example.Package"]);
        assert_eq!(strings(&stable, "data"), ["1.0.0"]);
        assert_eq!(strings(&pre, "data"), ["1.0.0", "2.0.0-pre"]);
    }

    /// A virtual repository merges its members' autocomplete answers, local
    /// entries first and winning, bounded by `take`. A member without the
    /// service and a member answering garbage are skipped, not fatal.
    #[tokio::test]
    async fn virtual_autocomplete_merges_members_and_skips_broken_ones() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let healthy = v3_upstream(&[
            ("PackageBaseAddress/3.0.0", "/flat/"),
            ("SearchAutocompleteService/3.0.0-rc", "/autocomplete"),
        ])
        .await;
        Mock::given(method("GET"))
            .and(path("/autocomplete"))
            .and(query_param("id", "Local.Package"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "totalHits": 2, "data": ["2.0.0", "0.9.0"],
            })))
            .with_priority(1)
            .mount(&healthy)
            .await;
        Mock::given(method("GET"))
            .and(path("/autocomplete"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "totalHits": 7, "data": ["local.package", "Remote.Package"],
            })))
            .mount(&healthy)
            .await;
        let garbage = v3_upstream(&[
            ("PackageBaseAddress/3.0.0", "/flat/"),
            ("SearchAutocompleteService", "/autocomplete"),
        ])
        .await;
        Mock::given(method("GET"))
            .and(path("/autocomplete"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not JSON"))
            .mount(&garbage)
            .await;
        let without = v3_upstream(&[("PackageBaseAddress/3.0.0", "/flat/")]).await;

        let (local_id, local_dir) = link_member(&fx, "local", None, 1).await;
        seed_version(&fx.pool, local_id, "Local.Package", "1.0.0", fx.user_id).await;
        let (garbage_id, garbage_dir) = link_member(&fx, "remote", Some(&garbage), 2).await;
        let (without_id, without_dir) = link_member(&fx, "remote", Some(&without), 3).await;
        let (healthy_id, healthy_dir) = link_member(&fx, "remote", Some(&healthy), 4).await;

        let app = app(&fx);
        let key = &fx.repo_key;
        let (status, merged) = get_json(
            &app,
            format!("/{key}/v3/autocomplete?q=package&semVerLevel=2.0.0"),
        )
        .await;
        let (_, bounded) = get_json(&app, format!("/{key}/v3/autocomplete?q=package&take=1")).await;
        let (_, versions) =
            get_json(&app, format!("/{key}/v3/autocomplete?id=Local.Package")).await;

        for (id, dir) in [
            (local_id, local_dir),
            (garbage_id, garbage_dir),
            (without_id, without_dir),
            (healthy_id, healthy_dir),
        ] {
            tdh::cleanup_member_repo(&fx.pool, id, &dir).await;
        }
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{merged}");
        assert_eq!(
            strings(&merged, "data"),
            ["Local.Package", "Remote.Package"]
        );
        assert_eq!(
            merged["totalHits"], 7,
            "max of the local and upstream totals"
        );
        assert_eq!(strings(&bounded, "data"), ["Local.Package"]);
        assert_eq!(
            strings(&versions, "data"),
            ["0.9.0", "1.0.0", "2.0.0"],
            "a merged version list is sorted by version"
        );
        assert_eq!(versions["totalHits"], 3);
    }

    pub(super) async fn mount_gzip_registration(
        upstream: &MockServer,
        at: &str,
        body: serde_json::Value,
    ) {
        use flate2::{write::GzEncoder, Compression};

        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        serde_json::to_writer(&mut encoder, &body).unwrap();
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .insert_header("content-encoding", "gzip")
                    .set_body_bytes(encoder.finish().unwrap()),
            )
            .mount(upstream)
            .await;
    }

    /// nuget.org answers a search without `semVerLevel` with links to its
    /// legacy registration base; they must stay on the proxy too (#7483).
    #[tokio::test]
    async fn remote_search_rewrites_links_to_the_legacy_registration_base() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = v3_upstream(&[
            ("RegistrationsBaseUrl", "/legacy/"),
            ("RegistrationsBaseUrl/3.6.0", "/semver2/"),
            ("PackageBaseAddress/3.0.0", "/flat/"),
            ("SearchQueryService", "/query"),
        ])
        .await;
        let uri = upstream.uri();
        mount_json(
            &upstream,
            "/query",
            serde_json::json!({"totalHits": 1, "data": [{
                "id": "Serilog",
                "version": "1.0.0",
                "registration": format!("{uri}/legacy/serilog/index.json"),
                "versions": [{
                    "version": "1.0.0",
                    "@id": format!("{uri}/legacy/serilog/1.0.0.json")
                }]
            }]}),
        )
        .await;
        set_upstream(&fx.pool, fx.repo_id, &upstream).await;

        let (status, body) =
            get_json(&app(&fx), format!("/{}/v3/search?q=serilog", fx.repo_key)).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{body}");
        let base = format!("/nuget/{}/v3/registration/serilog", fx.repo_key);
        let hit = &body["data"][0];
        for (link, file) in [
            (&hit["registration"], "index.json"),
            (&hit["versions"][0]["@id"], "1.0.0.json"),
        ] {
            let link = link.as_str().unwrap_or_default();
            assert!(link.ends_with(&format!("{base}/{file}")), "{body}");
        }
        assert!(!body.to_string().contains(&uri), "{body}");
    }

    /// The paginated registration page a remote index links to (Serilog's
    /// `page/0.1.6/1.2.47.json`) must resolve through AK, rewritten onto AK.
    #[tokio::test]
    async fn registration_page_is_proxied_and_rewritten() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = v3_upstream(&[
            ("RegistrationsBaseUrl", "/legacy/"),
            ("RegistrationsBaseUrl/3.6.0", "/v3-registration/"),
            ("PackageBaseAddress/3.0.0", "/v3-flatcontainer/"),
        ])
        .await;
        let uri = upstream.uri();
        let page = format!("{uri}/v3-registration/serilog/page/0.1.6/1.2.47.json");
        mount_gzip_registration(
            &upstream,
            "/v3-registration/serilog/index.json",
            serde_json::json!({"count": 1, "items": [{"@id": page}]}),
        )
        .await;
        mount_gzip_registration(
            &upstream,
            "/v3-registration/serilog/page/0.1.6/1.2.47.json",
            serde_json::json!({
                "@id": page,
                "items": [{"catalogEntry": {
                    "@id": format!("{uri}/v3-registration/serilog/1.2.47.json"),
                    "packageContent":
                        format!("{uri}/v3-flatcontainer/serilog/1.2.47/serilog.1.2.47.nupkg"),
                }}],
            }),
        )
        .await;
        set_upstream(&fx.pool, fx.repo_id, &upstream).await;
        let app = app(&fx);

        let (index_status, index) = get_json(
            &app,
            format!("/{}/v3/registration/serilog/index.json", fx.repo_key),
        )
        .await;
        assert_eq!(index_status, StatusCode::OK, "{index}");
        let page_url = index["items"][0]["@id"].as_str().expect("page @id");
        assert!(!page_url.contains(&uri), "{page_url}");
        let page_path = reqwest::Url::parse(page_url)
            .unwrap()
            .path()
            .strip_prefix("/nuget")
            .expect("NuGet route prefix")
            .to_string();
        let (status, body) = tdh::send(app.clone(), tdh::get(page_path)).await;
        fx.teardown().await;

        let body = String::from_utf8_lossy(&body);
        assert_eq!(status, StatusCode::OK, "{page_url}: {body}");
        assert!(!body.contains(&uri), "upstream URL leaked: {body}");
        assert!(body.contains(&format!("/{}/v3/registration/serilog/", fx.repo_key)));
        assert!(body.contains(&format!("/{}/v3/flatcontainer/serilog/", fx.repo_key)));
    }

    /// #3899: a registration page the upstream does not serve reached the log
    /// only as the request's final 404. The failing step, the upstream it was
    /// resolved against and the redacted fetch target are now recorded.
    #[tokio::test]
    async fn registration_page_failure_logs_the_step_upstream_and_status() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = v3_upstream(&[("RegistrationsBaseUrl/3.6.0", "/v3-registration/")]).await;
        Mock::given(method("GET"))
            .and(path("/v3-registration/serilog/page/0.1.6/1.2.47.json"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&upstream)
            .await;
        set_upstream(&fx.pool, fx.repo_id, &upstream).await;
        let app = app(&fx);

        let capture = tdh::LogCapture::default();
        let status = {
            let _guard = capture.install(tracing::Level::INFO);
            let (status, _) = tdh::send(
                app.clone(),
                tdh::get(format!(
                    "/{}/v3/registration/serilog/page/0.1.6/1.2.47.json",
                    fx.repo_key
                )),
            )
            .await;
            status
        };
        let first_phase = capture.text().len();

        // An upstream configured with `user:pass@` credentials never reaches
        // these log lines unredacted.
        let with_userinfo = upstream.uri().replacen("://", "://ak-user:sekret-pass@", 1);
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{with_userinfo}/v3/index.json"))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("set credentialed upstream");
        {
            let _guard = capture.install(tracing::Level::INFO);
            tdh::send(
                app,
                tdh::get(format!(
                    "/{}/v3/registration/serilog/page/1.2.48/2.0.0.json",
                    fx.repo_key
                )),
            )
            .await;
        }
        fx.teardown().await;

        let all = capture.text();
        let credentialed: Vec<&str> = all[first_phase..]
            .lines()
            .filter(|l| l.contains("NuGet upstream resolution step"))
            .collect();
        assert!(!credentialed.is_empty(), "no step logged: {all}");
        for line in credentialed {
            assert!(!line.contains("sekret-pass"), "password logged: {line}");
            assert!(!line.contains("ak-user"), "username logged: {line}");
            assert!(line.contains(&upstream.uri()), "upstream missing: {line}");
        }

        assert_eq!(status, StatusCode::NOT_FOUND);
        let logs = &all[..first_phase];
        let line = logs
            .lines()
            .find(|l| l.contains("step=\"registration_page\""))
            .unwrap_or_else(|| panic!("no registration_page failure logged: {logs}"));
        assert!(line.contains("status=404"), "{line}");
        assert!(line.contains(&upstream.uri()), "upstream missing: {line}");
        assert!(
            line.contains("/v3-registration/serilog/page/0.1.6/1.2.47.json"),
            "target missing: {line}"
        );
    }

    #[tokio::test]
    async fn registration_paths_are_validated_before_any_upstream_fetch() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        set_upstream(&fx.pool, fx.repo_id, &upstream).await;
        let app = app(&fx);
        let key = &fx.repo_key;

        let mut statuses = Vec::new();
        for subpath in [
            "page/item%3Fx=.json",
            "page/item%23anchor.json",
            "page/%2E%2E/item.json",
            "page/item%5Cpath.json",
            "page/item.txt",
        ] {
            let (status, _) = tdh::send(
                app.clone(),
                tdh::get(format!("/{key}/v3/registration/serilog/{subpath}")),
            )
            .await;
            statuses.push((subpath, status));
        }
        let (bad_id, _) = tdh::send(
            app.clone(),
            tdh::get(format!("/{key}/v3/registration/serilog%3Fx/index.json")),
        )
        .await;
        let requests = upstream.received_requests().await.unwrap();
        fx.teardown().await;

        for (subpath, status) in statuses {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{subpath}");
        }
        assert_eq!(bad_id, StatusCode::BAD_REQUEST);
        assert!(requests.is_empty(), "unsafe paths must not reach upstream");
    }

    #[tokio::test]
    async fn registration_page_rejects_an_invalid_upstream_document() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = v3_upstream(&[("RegistrationsBaseUrl/3.6.0", "/registration")]).await;
        Mock::given(method("GET"))
            .and(path("/registration/example.package/page/1.0.0/2.0.0.json"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not JSON"))
            .mount(&upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/registration/example.package/page/3.0.0/4.0.0.json"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(vec![0xff, 0xfe, 0x7b]))
            .mount(&upstream)
            .await;
        set_upstream(&fx.pool, fx.repo_id, &upstream).await;
        let app = app(&fx);

        let mut statuses = Vec::new();
        for page in ["1.0.0/2.0.0.json", "3.0.0/4.0.0.json"] {
            let (status, _) = tdh::send(
                app.clone(),
                tdh::get(format!(
                    "/{}/v3/registration/example.package/page/{page}",
                    fx.repo_key
                )),
            )
            .await;
            statuses.push((page, status));
        }
        fx.teardown().await;

        for (page, status) in statuses {
            assert_eq!(status, StatusCode::BAD_GATEWAY, "{page}");
        }
    }

    /// nuget.org advertises autocomplete on its `azuresearch-*` hosts. An
    /// off-origin autocomplete base is asked, but never with the repository's
    /// configured upstream credentials (#2925).
    #[tokio::test]
    async fn remote_autocomplete_off_origin_is_served_but_anonymous() {
        if std::env::var("JWT_SECRET").is_err() && std::env::var("SSO_ENCRYPTION_KEY").is_err() {
            return;
        }
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        // Two servers on different ports are different origins.
        let search_host = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/autocomplete"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "totalHits": 1, "data": ["Newtonsoft.Json"],
            })))
            .mount(&search_host)
            .await;
        let index_host = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v3/index.json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "version": "3.0.0",
                "resources": [
                    {"@id": format!("{}/flat/", index_host.uri()), "@type": "PackageBaseAddress/3.0.0"},
                    {"@id": format!("{}/autocomplete", search_host.uri()), "@type": "SearchAutocompleteService"},
                ],
            })))
            .mount(&index_host)
            .await;
        set_upstream(&fx.pool, fx.repo_id, &index_host).await;
        let creds = crate::services::upstream_auth::build_credentials_json(
            &crate::services::upstream_auth::UpstreamAuthType::Bearer {
                token: "sekret-token".to_string(),
            },
        );
        crate::services::upstream_auth::save_upstream_auth(&fx.pool, fx.repo_id, "bearer", &creds)
            .await
            .expect("save upstream auth");

        let (status, body) = get_json(
            &app(&fx),
            format!("/{}/v3/autocomplete?q=newtonsoft", fx.repo_key),
        )
        .await;
        let index_credentialed = index_host
            .received_requests()
            .await
            .unwrap()
            .iter()
            .any(|r| r.headers.get("authorization").is_some());
        let autocomplete_requests = search_host.received_requests().await.unwrap();
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(strings(&body, "data"), ["Newtonsoft.Json"]);
        assert!(index_credentialed, "control: credentials apply on-origin");
        assert_eq!(autocomplete_requests.len(), 1);
        assert!(
            autocomplete_requests[0]
                .headers
                .get("authorization")
                .is_none(),
            "an off-origin autocomplete fetch must carry no credentials"
        );
    }

    /// A V2 upstream's registration is synthesized inline (#4122) and links no
    /// pages, so a page request is a 404 rather than a failed V3 discovery.
    #[tokio::test]
    async fn registration_page_is_not_found_for_a_v2_upstream() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        set_upstream(&fx.pool, fx.repo_id, &upstream).await;

        let (status, _) = tdh::send(
            app(&fx),
            tdh::get(format!(
                "/{}/v3/registration/example.package/page/1.0.0/2.0.0.json",
                fx.repo_key
            )),
        )
        .await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// A virtual repository asks its remote members for a page in priority
    /// order, skipping a failing one, and answers 404 when none serves it.
    #[tokio::test]
    async fn virtual_registration_page_walks_remote_members() {
        let Some(fx) = tdh::Fixture::setup("virtual", "nuget").await else {
            return;
        };
        let failing = failing_upstream(502).await;
        let healthy = v3_upstream(&[("RegistrationsBaseUrl/3.6.0", "/registration")]).await;
        mount_json(
            &healthy,
            "/registration/example.package/page/1.0.0/2.0.0.json",
            serde_json::json!({
                "@id": format!("{}/registration/example.package/page/1.0.0/2.0.0.json", healthy.uri()),
                "items": [],
            }),
        )
        .await;
        let (failing_id, failing_dir) = link_member(&fx, "remote", Some(&failing), 1).await;
        let (healthy_id, healthy_dir) = link_member(&fx, "remote", Some(&healthy), 2).await;
        let (hosted_id, hosted_dir) = link_member(&fx, "local", None, 3).await;
        let app = app(&fx);

        let (found, body) = tdh::send(
            app.clone(),
            tdh::get(format!(
                "/{}/v3/registration/example.package/page/1.0.0/2.0.0.json",
                fx.repo_key
            )),
        )
        .await;
        let (missing, _) = tdh::send(
            app,
            tdh::get(format!(
                "/{}/v3/registration/other.package/page/1.0.0/2.0.0.json",
                fx.repo_key
            )),
        )
        .await;

        for (id, dir) in [
            (failing_id, failing_dir),
            (healthy_id, healthy_dir),
            (hosted_id, hosted_dir),
        ] {
            tdh::cleanup_member_repo(&fx.pool, id, &dir).await;
        }
        fx.teardown().await;

        let body = String::from_utf8_lossy(&body);
        assert_eq!(found, StatusCode::OK, "{body}");
        assert!(
            body.contains(&format!("/{}/v3/registration/", fx.repo_key)),
            "{body}"
        );
        assert!(!body.contains(&healthy.uri()), "{body}");
        assert_eq!(missing, StatusCode::NOT_FOUND);
    }
}

/// #4102: scan-on-proxy for NuGet (and Chocolatey / PowerShell) packages on
/// the V3 flat container, the legacy V2 `package/` route and the Virtual
/// member walk.
#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod scan_on_proxy_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use crate::services::scanner_service::{ComponentEcosystem, ExpectedComponent};
    use bytes::Bytes;
    use uuid::Uuid;
    use wiremock::matchers::{method, path as wpath};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ID: &str = "widget";
    const VERSION: &str = "1.0.0";
    const FILE: &str = "widget.1.0.0.nupkg";
    const FLAT: &str = "v3/flatcontainer/widget/1.0.0/widget.1.0.0.nupkg";
    const V2_KEY: &str = "v2/package/widget/1.0.0/package.nupkg";

    /// A `.nupkg` declaring `id@version` in its `.nuspec`. A nonce entry keeps
    /// every fixture's digest unique: proxy scan verdicts are global and keyed
    /// on the content digest.
    fn nupkg(id: &str, version: &str) -> Vec<u8> {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        zip.start_file(format!("{id}.nuspec"), opts).unwrap();
        write!(
            zip,
            "<package><metadata><id>{id}</id><version>{version}</version>\
             <authors>a</authors><description>d</description></metadata></package>"
        )
        .unwrap();
        zip.start_file("nonce.txt", opts).unwrap();
        zip.write_all(Uuid::new_v4().as_bytes()).unwrap();
        zip.finish().unwrap().into_inner()
    }

    /// The flat-container `.nupkg` as the shared archive rig drives it
    /// (#5076): the row's bytes, graded under the pin the proxied gate gives
    /// the same package.
    fn stored_row_case(
        _mock: &str,
    ) -> crate::api::handlers::proxy_scan_archive::test_support::ArchiveCase {
        crate::api::handlers::proxy_scan_archive::test_support::ArchiveCase {
            format: "nuget",
            router: super::router,
            uri: Box::new(|key| format!("/{key}/{FLAT}")),
            package_path: format!("/flat/{ID}/{VERSION}/{FILE}"),
            extra: Vec::new(),
            body: nupkg(ID, VERSION),
            recorded_path: FLAT.to_string(),
            file: FILE.to_string(),
            pin: crate::services::scanner_service::hosted_upload_pin(
                "nuget",
                FILE,
                ID,
                Some(VERSION),
            ),
        }
    }

    /// #5076: a `.nupkg` row the scanning Remote holds itself (replicated,
    /// or pushed into the remote) is served through the gate, as the proxied
    /// package is. Fails on `main`: the row streamed ungated (200, no
    /// `X-AK-Scan`) under every policy.
    #[tokio::test]
    async fn a_stored_row_of_a_scanning_remote_is_gated_5076() {
        crate::api::handlers::proxy_scan_archive::test_support::stored_row_is_gated(
            stored_row_case,
            crate::api::handlers::proxy_scan_archive::test_support::StoredRowSeed {
                path: FLAT.to_string(),
                name: ID.to_string(),
                version: VERSION.to_string(),
            },
        )
        .await;
    }

    /// A V3 upstream advertising `{uri}/flat/` as its PackageBaseAddress.
    async fn v3_upstream() -> MockServer {
        let server = MockServer::start().await;
        let index = serde_json::json!({
            "version": "3.0.0",
            "resources": [
                {"@id": format!("{}/flat/", server.uri()), "@type": "PackageBaseAddress/3.0.0"},
            ],
        });
        Mock::given(method("GET"))
            .and(wpath("/v3/index.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(index.to_string()),
            )
            .mount(&server)
            .await;
        server
    }

    fn v3_index_url(server: &MockServer) -> String {
        format!("{}/v3/index.json", server.uri())
    }

    /// Serve `body` at `route` with `status`, expecting `times` hits.
    async fn mount(
        server: &MockServer,
        route: &str,
        status: u16,
        body: Vec<u8>,
        times: impl Into<wiremock::Times>,
    ) {
        Mock::given(method("GET"))
            .and(wpath(route.to_string()))
            .respond_with(ResponseTemplate::new(status).set_body_bytes(body))
            .expect(times)
            .mount(server)
            .await;
    }

    async fn mount_flat(server: &MockServer, body: Vec<u8>, times: u64) {
        mount(
            server,
            &format!("/flat/{ID}/{VERSION}/{FILE}"),
            200,
            body,
            times,
        )
        .await;
    }

    async fn pull(app: axum::Router, uri: String) -> (StatusCode, Bytes, HeaderMap) {
        tdh::send_with_headers(app, tdh::get(uri)).await
    }

    async fn pull_anon(
        state: &SharedState,
        repo_key: &str,
        route: &str,
    ) -> (StatusCode, Bytes, HeaderMap) {
        pull(
            tdh::router_anon(super::router(), state.clone()),
            format!("/{repo_key}/{route}"),
        )
        .await
    }

    /// A state whose proxy service caches under a fresh temp dir.
    fn proxy_state(fx: &tdh::Fixture) -> (SharedState, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), dir.path().to_str().unwrap());
        let state =
            tdh::build_state_with_proxy(fx.pool.clone(), dir.path().to_str().unwrap(), proxy);
        (state, dir)
    }

    fn assert_scan_blocked(status: StatusCode, body: &Bytes, file: &str) {
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{}",
            String::from_utf8_lossy(body)
        );
        let body: serde_json::Value = serde_json::from_slice(body).unwrap();
        assert_eq!(body["error"], "scan_blocked");
        assert_eq!(body["file"], file);
    }

    // -- pure helpers ------------------------------------------------------

    #[test]
    fn ambiguous_coordinates_are_rejected() {
        for bad in [
            &["widget/1.0.0/widget.1.0.0.nupkg#"][..],
            &["widget", "1.0.0/x"],
            &["widget", "1.0.0", "widget.1.0.0.nupkg?x"],
            &["widget", "1.0.0", "a\\b.nupkg"],
            &["widget#", "1.0.0"],
            &["widget;x", "1.0.0"],
            &["wid get", "1.0.0"],
            &["widget%2e", "1.0.0"],
            &["widget", "1.0.0\t"],
            &["widget", "1.0."],
            &["..", "1.0.0"],
            &[".", "1.0.0"],
            &["", "1.0.0"],
        ] {
            let resp = reject_ambiguous_nuget_coordinate(bad).expect_err(&format!("{bad:?}"));
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "{bad:?}");
        }
        for ok in [
            &["Newtonsoft.Json", "12.0.1", "newtonsoft.json.12.0.1.nupkg"][..],
            &["my_pkg-x", "1.0.0-beta.1+sha.5"],
            &["widget"],
        ] {
            assert!(reject_ambiguous_nuget_coordinate(ok).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn only_the_nuspec_passes_unscanned() {
        for scanned in [
            FILE,
            "WIDGET.1.0.0.NUPKG",
            "widget.1.0.0.snupkg",
            "readme.txt",
        ] {
            assert!(nuget_file_is_scanned(scanned), "{scanned}");
        }
        for passthrough in ["widget.nuspec", "Widget.NUSPEC"] {
            assert!(!nuget_file_is_scanned(passthrough), "{passthrough}");
        }
    }

    #[test]
    fn identity_is_pinned_only_when_the_nuspec_agrees() {
        use proxy_helpers::ProxyScanIdentity as Id;
        let ours = Bytes::from(nupkg("Widget", VERSION));
        match nupkg_identity(FILE, ID, VERSION, &ours) {
            Id::Established(pin) => assert_eq!(
                pin,
                ExpectedComponent::new(ComponentEcosystem::NuGet, ID, VERSION)
            ),
            _ => panic!("an agreeing .nuspec establishes the coordinate"),
        }
        // The flat container's normalized version against a nuspec that
        // spells it `1.0`.
        let short = Bytes::from(nupkg("widget", "1.0"));
        assert!(matches!(
            nupkg_identity(FILE, ID, VERSION, &short),
            Id::Established(_)
        ));
        // A symbols package carries no identity to pin: scanned unpinned.
        assert!(matches!(
            nupkg_identity("widget.1.0.0.snupkg", ID, VERSION, &ours),
            Id::NotApplicable
        ));
        for (what, bytes, file) in [
            (
                "another version",
                Bytes::from(nupkg("widget", "2.0.0")),
                FILE,
            ),
            (
                "another package",
                Bytes::from(nupkg("gadget", VERSION)),
                FILE,
            ),
            ("not a package", Bytes::from_static(b"<html>"), FILE),
            ("not a .nupkg name", ours.clone(), "widget.txt"),
        ] {
            assert!(
                matches!(nupkg_identity(file, ID, VERSION, &bytes), Id::Unestablished),
                "{what}"
            );
        }
    }

    #[test]
    fn scanned_response_forwards_the_coding_and_upstream_type() {
        let body = proxy_helpers::ScannedProxyBody {
            bytes: Bytes::from_static(b"abc"),
            content_type: None,
            content_encoding: Some("gzip".to_string()),
            digest: "d".to_string(),
        };
        let resp = scanned_nupkg_response(FILE, body);
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers()[CONTENT_TYPE], "application/octet-stream");
        assert_eq!(resp.headers()[CONTENT_ENCODING], "gzip");
        assert_eq!(resp.headers()[CONTENT_LENGTH], "3");
        let body = proxy_helpers::ScannedProxyBody {
            bytes: Bytes::from_static(b"abc"),
            content_type: Some("application/zip".to_string()),
            content_encoding: None,
            digest: "d".to_string(),
        };
        let resp = scanned_nupkg_response(FILE, body);
        assert_eq!(resp.headers()[CONTENT_TYPE], "application/zip");
        assert!(resp.headers().get(CONTENT_ENCODING).is_none());
    }

    // -- Remote ------------------------------------------------------------

    /// Vulnerable package: 403 `scan_blocked` on the V3 and the V2 route,
    /// nothing recorded.
    #[tokio::test]
    async fn remote_vulnerable_package_is_blocked_on_v3_and_v2() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let server = v3_upstream().await;
        let bytes = nupkg(ID, VERSION);
        mount_flat(&server, bytes.clone(), 1).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &v3_index_url(&server)).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
        let digest = tdh::seed_proxy_verdict(&fx.pool, &bytes, fx.repo_id, true).await;

        let (status, body, _) = pull_anon(
            &state,
            &fx.repo_key,
            &format!("v3/flatcontainer/{ID}/{VERSION}/{FILE}"),
        )
        .await;
        assert_scan_blocked(status, &body, FILE);
        // The V2 route shares the V3 client's cached body (#4122) and its
        // verdict: no second upstream hit.
        let (status, body, _) =
            pull_anon(&state, &fx.repo_key, &format!("v2/package/{ID}/{VERSION}")).await;
        assert_scan_blocked(status, &body, FILE);
        assert_eq!(
            tdh::proxy_downloads_recorded(&fx.pool, fx.repo_id, FLAT).await,
            0
        );

        server.verify().await;
        tdh::drop_proxy_verdicts(&fx.pool, &[digest]).await;
        fx.teardown().await;
    }

    /// Clean package: served with `X-AK-Scan: clean`, the second pull reuses
    /// the verdict and the cache (one upstream hit), each serve records once.
    #[tokio::test]
    async fn remote_clean_package_is_served_and_recorded_once_per_pull() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let server = v3_upstream().await;
        let bytes = nupkg(ID, VERSION);
        mount_flat(&server, bytes.clone(), 1).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &v3_index_url(&server)).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
        let digest = tdh::seed_proxy_verdict(&fx.pool, &bytes, fx.repo_id, false).await;
        tdh::pin_proxy_verdict(
            &fx.pool,
            &digest,
            &crate::services::scanner_service::ExpectedComponent::new(
                crate::services::scanner_service::ComponentEcosystem::NuGet,
                ID,
                VERSION,
            ),
        )
        .await;

        for pulls in 1..=2 {
            let (status, body, headers) = pull_anon(&state, &fx.repo_key, FLAT).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(&body[..], &bytes[..]);
            assert_eq!(headers["X-AK-Scan"], "clean");
            assert_eq!(
                tdh::proxy_downloads_recorded(&fx.pool, fx.repo_id, FLAT).await,
                pulls
            );
        }

        server.verify().await;
        tdh::drop_proxy_verdicts(&fx.pool, &[digest]).await;
        fx.teardown().await;
    }

    /// No verdict yet and no scanner: fail-open and record-only serve loudly
    /// pending, fail-closed withholds (423) and records nothing. Record-only
    /// serves even a vulnerable verdict, marked `recorded`. (The identity rule
    /// itself is pinned by `identity_is_pinned_only_when_the_nuspec_agrees`:
    /// without a scanner, fail-closed withholds either way.)
    #[tokio::test]
    async fn remote_package_honours_the_repository_action() {
        for (action, declared, vulnerable, expect, header) in [
            ("fail_open", VERSION, None, StatusCode::OK, Some("pending")),
            (
                "record_only",
                VERSION,
                None,
                StatusCode::OK,
                Some("pending"),
            ),
            (
                "record_only",
                VERSION,
                Some(true),
                StatusCode::OK,
                Some("recorded"),
            ),
            ("fail_closed", VERSION, None, StatusCode::LOCKED, None),
        ] {
            let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
                return;
            };
            let server = v3_upstream().await;
            let bytes = nupkg(ID, declared);
            mount_flat(&server, bytes.clone(), 1).await;
            let (state, _cache) = tdh::rewire_remote_proxy(&fx, &v3_index_url(&server)).await;
            tdh::enable_proxy_scan(&fx.pool, fx.repo_id, action).await;
            let mut digests = Vec::new();
            if let Some(vulnerable) = vulnerable {
                digests
                    .push(tdh::seed_proxy_verdict(&fx.pool, &bytes, fx.repo_id, vulnerable).await);
            }

            let (status, body, headers) = pull_anon(&state, &fx.repo_key, FLAT).await;
            assert_eq!(status, expect, "{action} {declared}");
            let served = status == StatusCode::OK;
            if served {
                assert_eq!(&body[..], &bytes[..]);
            }
            assert_eq!(
                headers.get("X-AK-Scan").map(|v| v.to_str().unwrap()),
                header,
                "{action}"
            );
            assert_eq!(
                tdh::proxy_downloads_recorded(&fx.pool, fx.repo_id, FLAT).await,
                i64::from(served),
                "{action}"
            );
            tdh::drop_proxy_verdicts(&fx.pool, &digests).await;
            drop(server);
            fx.teardown().await;
        }
    }

    /// A V2 (Chocolatey) upstream: the `package/{id}/{version}` route is
    /// gated under its own cache key, and so is the flat container answered
    /// from that V2 upstream.
    #[tokio::test]
    async fn remote_v2_upstream_package_is_gated() {
        let Some(fx) = tdh::Fixture::setup("remote", "chocolatey").await else {
            return;
        };
        let server = MockServer::start().await;
        let bytes = nupkg(ID, VERSION);
        mount(
            &server,
            &format!("/api/v2/package/{ID}/{VERSION}"),
            200,
            bytes.clone(),
            1,
        )
        .await;
        let (state, _cache) =
            tdh::rewire_remote_proxy(&fx, &format!("{}/api/v2", server.uri())).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
        let digest = tdh::seed_proxy_verdict(&fx.pool, &bytes, fx.repo_id, true).await;
        // A V2 feed holds one object per coordinate, the package. Any other
        // flat-container name used to be answered with the package bytes,
        // unscanned: a `.nuspec` request is a 404, cold and (below) warm.
        let nuspec = format!("v3/flatcontainer/{ID}/{VERSION}/{ID}.nuspec");
        let (status, _, _) = pull_anon(&state, &fx.repo_key, &nuspec).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "cold");

        let (status, body, _) =
            pull_anon(&state, &fx.repo_key, &format!("v2/package/{ID}/{VERSION}")).await;
        assert_scan_blocked(status, &body, FILE);
        let (status, body, _) = pull_anon(&state, &fx.repo_key, FLAT).await;
        assert_scan_blocked(status, &body, FILE);
        assert_eq!(
            tdh::proxy_downloads_recorded(&fx.pool, fx.repo_id, V2_KEY).await,
            0
        );
        // The gate committed the refused body to the cache before deciding
        // (#4365): it is still not reachable under another file name.
        for other in [
            nuspec,
            format!("v3/flatcontainer/{ID}/{VERSION}/{ID}.{VERSION}.snupkg"),
        ] {
            let (status, body, _) = pull_anon(&state, &fx.repo_key, &other).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "warm {other}");
            assert_ne!(&body[..], &bytes[..], "warm {other}");
        }

        server.verify().await;
        tdh::drop_proxy_verdicts(&fx.pool, &[digest]).await;
        fx.teardown().await;
    }

    /// With scan-on-proxy off nothing changes: the package streams, with no
    /// `X-AK-Scan`, even when its bytes carry a vulnerable verdict.
    #[tokio::test]
    async fn remote_without_scan_on_proxy_streams_unchanged() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let server = v3_upstream().await;
        let bytes = nupkg(ID, VERSION);
        mount_flat(&server, bytes.clone(), 1).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &v3_index_url(&server)).await;
        let digest = tdh::seed_proxy_verdict(&fx.pool, &bytes, fx.repo_id, true).await;

        let (status, body, headers) = pull_anon(&state, &fx.repo_key, FLAT).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], &bytes[..]);
        assert!(headers.get("X-AK-Scan").is_none());

        tdh::drop_proxy_verdicts(&fx.pool, &[digest]).await;
        drop(server);
        fx.teardown().await;
    }

    /// The `.nuspec` manifest is metadata and passes through unscanned.
    #[tokio::test]
    async fn remote_nuspec_passes_through() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let server = v3_upstream().await;
        let nuspec = format!(
            "<package><metadata><id>{ID}</id>{}</metadata></package>",
            Uuid::new_v4()
        )
        .into_bytes();
        mount(
            &server,
            &format!("/flat/{ID}/{VERSION}/{ID}.nuspec"),
            200,
            nuspec.clone(),
            1,
        )
        .await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &v3_index_url(&server)).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
        let digest = tdh::seed_proxy_verdict(&fx.pool, &nuspec, fx.repo_id, true).await;

        let route = format!("v3/flatcontainer/{ID}/{VERSION}/{ID}.nuspec");
        let (status, body, headers) = pull_anon(&state, &fx.repo_key, &route).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(&body[..], &nuspec[..]);
        assert!(headers.get("X-AK-Scan").is_none());

        server.verify().await;
        tdh::drop_proxy_verdicts(&fx.pool, &[digest]).await;
        fx.teardown().await;
    }

    /// An encoded `/` plus `#` in the id used to fetch the `.nupkg` through
    /// the version-list route, which serves upstream bytes verbatim and never
    /// reaches the gate. Every proxied route refuses such a coordinate before
    /// any upstream request.
    #[tokio::test]
    async fn ambiguous_coordinates_never_reach_upstream() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let server = v3_upstream().await;
        mount_flat(&server, nupkg(ID, VERSION), 0).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &v3_index_url(&server)).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;

        for route in [
            format!("v3/flatcontainer/{ID}%2F{VERSION}%2F{FILE}%23/index.json"),
            format!("v3/flatcontainer/{ID}/{VERSION}%2F{FILE}%3F/{ID}.nuspec"),
            format!("v3/flatcontainer/{ID}/{VERSION}/{FILE}%3Fx"),
            format!("v2/package/{ID}/{VERSION}/extra"),
            format!("v2/package/{ID}%23/{VERSION}"),
        ] {
            let (status, _, _) = pull_anon(&state, &fx.repo_key, &route).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{route}");
        }

        server.verify().await;
        fx.teardown().await;
    }

    /// A Remote package row recording `checksum` whose blob was never
    /// written, so a pull takes the row-repair arm. Returns the row id.
    async fn seed_blobless_row(fx: &tdh::Fixture, checksum: &str) -> Uuid {
        sqlx::query_scalar(
            "INSERT INTO artifacts ( \
                 repository_id, path, name, version, size_bytes, \
                 checksum_sha256, content_type, storage_key, uploaded_by \
             ) VALUES ($1, $2, $3, $4, 1, $5, 'application/octet-stream', $2, $6) \
             RETURNING id",
        )
        .bind(fx.repo_id)
        .bind(format!("{ID}/{VERSION}/{FILE}-{}", Uuid::new_v4()))
        .bind(ID)
        .bind(VERSION)
        .bind(checksum)
        .bind(fx.user_id)
        .fetch_one(&fx.pool)
        .await
        .expect("seed blob-less nuget row")
    }

    /// Row repair with no recorded digest re-fetches upstream bytes, and a
    /// scanning repository gates them: 403 on a vulnerable verdict, on the
    /// cold pull AND on the warm one (the gate committed the refused body to
    /// the proxy cache, which the repair used to copy into the row and serve
    /// with no verdict). A clean package is served once, counted once as the
    /// row's download and never as a proxy download (#3446).
    #[tokio::test]
    async fn remote_row_repair_without_a_digest_is_gated() {
        for vulnerable in [true, false] {
            let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
                return;
            };
            let server = v3_upstream().await;
            let bytes = nupkg(ID, VERSION);
            mount_flat(&server, bytes.clone(), 1).await;
            let (state, _cache) = tdh::rewire_remote_proxy(&fx, &v3_index_url(&server)).await;
            tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
            let digest = tdh::seed_proxy_verdict(&fx.pool, &bytes, fx.repo_id, vulnerable).await;
            tdh::pin_proxy_verdict(
                &fx.pool,
                &digest,
                &crate::services::scanner_service::ExpectedComponent::new(
                    crate::services::scanner_service::ComponentEcosystem::NuGet,
                    ID,
                    VERSION,
                ),
            )
            .await;
            let row = seed_blobless_row(&fx, "no-recorded-digest").await;

            for pull in ["cold", "warm"] {
                let (status, body, headers) = pull_anon(&state, &fx.repo_key, FLAT).await;
                if vulnerable {
                    assert_scan_blocked(status, &body, FILE);
                } else {
                    assert_eq!(status, StatusCode::OK, "{pull}");
                    assert_eq!(&body[..], &bytes[..], "{pull}");
                    assert_eq!(headers["X-AK-Scan"], "clean", "{pull}");
                }
            }
            let served = if vulnerable { 0 } else { 2 };
            assert_eq!(
                tdh::download_count_eventually(&fx.pool, row, served).await,
                served
            );
            assert_eq!(
                tdh::proxy_downloads_recorded(&fx.pool, fx.repo_id, FLAT).await,
                0
            );

            server.verify().await;
            tdh::drop_proxy_verdicts(&fx.pool, &[digest]).await;
            fx.teardown().await;
        }
    }

    /// Row repair WITH a recorded digest serves exactly those bytes, so a
    /// stored `vulnerable` verdict for that digest refuses the pull before
    /// any upstream request.
    #[tokio::test]
    async fn remote_row_repair_with_a_known_vulnerable_digest_is_refused() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let server = v3_upstream().await;
        let bytes = nupkg(ID, VERSION);
        mount_flat(&server, bytes.clone(), 0).await;
        let (state, _cache) = tdh::rewire_remote_proxy(&fx, &v3_index_url(&server)).await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_open").await;
        let digest = tdh::seed_proxy_verdict(&fx.pool, &bytes, fx.repo_id, true).await;
        let row = seed_blobless_row(&fx, &digest).await;

        let (status, body, _) = pull_anon(&state, &fx.repo_key, FLAT).await;
        assert_scan_blocked(status, &body, FILE);
        assert_eq!(tdh::download_count(&fx.pool, row).await, 0);
        // #4987: audited as the gate's own refusal is.
        let audit = tdh::audit_row_eventually(&fx.pool, fx.repo_id, "PROXY_SCAN_BLOCKED").await;
        let _ = sqlx::query("DELETE FROM audit_log WHERE resource_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        assert_eq!(audit.details["path"], FILE);
        assert_eq!(audit.details["checksum_sha256"], digest);

        server.verify().await;
        tdh::drop_proxy_verdicts(&fx.pool, &[digest]).await;
        fx.teardown().await;
    }

    /// A `.nupkg` carrying the real Newtonsoft.Json 12.0.1 manifest exactly
    /// as nuget.org ships it (BOM, `<?xml ...?>` declaration, CRLF), plus a
    /// nonce so the digest is this test's own.
    fn real_world_nupkg() -> Vec<u8> {
        use std::io::Write;
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        zip.start_file("Newtonsoft.Json.nuspec", opts).unwrap();
        zip.write_all(crate::formats::nuget::real_world_nuspec().as_bytes())
            .unwrap();
        zip.start_file("nonce.txt", opts).unwrap();
        zip.write_all(Uuid::new_v4().as_bytes()).unwrap();
        zip.finish().unwrap().into_inner()
    }

    #[test]
    fn a_real_world_package_establishes_its_identity() {
        let bytes = Bytes::from(real_world_nupkg());
        match nupkg_identity(
            "newtonsoft.json.12.0.1.nupkg",
            "newtonsoft.json",
            "12.0.1",
            &bytes,
        ) {
            proxy_helpers::ProxyScanIdentity::Established(pin) => assert_eq!(
                pin,
                ExpectedComponent::new(ComponentEcosystem::NuGet, "newtonsoft.json", "12.0.1")
            ),
            _ => panic!("a real nuspec (BOM, declaration, CRLF) must establish the identity"),
        }
    }

    /// Hardware verification found every real nuget.org package withheld
    /// (`423` under fail-closed, never scanned under fail-open): the
    /// manifest's XML declaration broke the nuspec parser, so the identity was
    /// never established and the gate never scanned. With a real manifest
    /// and a live (mock) engine, fail-closed now scans inline: a vulnerable
    /// result is `403 scan_blocked`, a clean one `200 clean`, and the engine
    /// ran exactly once either way.
    #[tokio::test]
    async fn remote_real_world_package_is_scanned_inline_under_fail_closed() {
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        const ROUTE: &str = "v3/flatcontainer/newtonsoft.json/12.0.1/newtonsoft.json.12.0.1.nupkg";
        for (rescan, vulnerable) in [
            (MockCveRescan::Vulnerable, true),
            (MockCveRescan::Clean, false),
        ] {
            let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
                return;
            };
            let server = v3_upstream().await;
            let bytes = real_world_nupkg();
            mount(
                &server,
                "/flat/newtonsoft.json/12.0.1/newtonsoft.json.12.0.1.nupkg",
                200,
                bytes.clone(),
                1,
            )
            .await;
            sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
                .bind(v3_index_url(&server))
                .bind(fx.repo_id)
                .execute(&fx.pool)
                .await
                .expect("point the remote at the mock");
            tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;
            let dir = tempfile::tempdir().expect("tempdir");
            let (scanner, scans) = VersionedCveScanner::counting(Some("grype-4102-test"), rescan);
            let state = tdh::build_scan_state_with_leaf_scanners(
                &fx,
                dir.path().to_str().unwrap(),
                vec![std::sync::Arc::new(scanner)],
            );

            let (status, body, headers) = pull_anon(&state, &fx.repo_key, ROUTE).await;
            if vulnerable {
                assert_scan_blocked(status, &body, "newtonsoft.json.12.0.1.nupkg");
            } else {
                assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
                assert_eq!(&body[..], &bytes[..]);
                assert_eq!(headers["X-AK-Scan"], "clean");
            }
            assert_eq!(
                scans.load(std::sync::atomic::Ordering::SeqCst),
                1,
                "the engine must actually scan a real package"
            );

            let digest = proxy_helpers::sha256_hex(&Bytes::from(bytes));
            tdh::drop_proxy_verdicts(&fx.pool, &[digest]).await;
            server.verify().await;
            fx.teardown().await;
        }
    }

    // -- Virtual -----------------------------------------------------------

    /// A Virtual fixture with its proxy-backed state and the caller's auth.
    async fn virtual_fixture() -> Option<(tdh::Fixture, SharedState, tempfile::TempDir)> {
        let fx = tdh::Fixture::setup("virtual", "nuget").await?;
        let (state, dir) = proxy_state(&fx);
        Some((fx, state, dir))
    }

    async fn pull_virtual(
        fx: &tdh::Fixture,
        state: &SharedState,
        route: &str,
    ) -> (StatusCode, Bytes, HeaderMap) {
        let auth = tdh::make_auth(fx.user_id, &fx.username);
        pull(
            tdh::router_with_auth(super::router(), state.clone(), auth),
            format!("/{}/{route}", fx.repo_key),
        )
        .await
    }

    #[tokio::test]
    async fn virtual_v2_fallback_preserves_scan_policy_and_terminal_verdicts() {
        use crate::services::scanner_service::test_helpers::{MockCveRescan, VersionedCveScanner};
        for v2_upstream in [true, false] {
            for scan_parent in [true, false] {
                for vulnerable in [Some(true), Some(false), None] {
                    let Some((fx, mut state, cache)) = virtual_fixture().await else {
                        return;
                    };
                    let scans = if vulnerable == Some(false) {
                        let (scanner, scans) = VersionedCveScanner::counting(
                            Some("grype-4328-test"),
                            MockCveRescan::Clean,
                        );
                        state = tdh::build_scan_state_with_leaf_scanners(
                            &fx,
                            cache.path().to_str().unwrap(),
                            vec![std::sync::Arc::new(scanner)],
                        );
                        Some(scans)
                    } else {
                        None
                    };
                    let first = if v2_upstream {
                        let server = MockServer::start().await;
                        mount(&server, "/api/v2/index.json", 503, Vec::new(), 2).await;
                        server
                    } else {
                        v3_upstream().await
                    };
                    let bytes = nupkg(ID, VERSION);
                    let (upstream_url, route, cache_key) = if v2_upstream {
                        (
                            format!("{}/api/v2", first.uri()),
                            format!("/api/v2/package/{ID}/{VERSION}"),
                            V2_KEY,
                        )
                    } else {
                        (
                            v3_index_url(&first),
                            format!("/flat/{ID}/{VERSION}/{FILE}"),
                            FLAT,
                        )
                    };
                    // #4514: a package that is inconclusive under fail-closed
                    // (no verdict, no scanner) is not cached, so each of the
                    // two pulls fetches it; a verdict-decided one is cached.
                    let package_fetches = if vulnerable.is_none() { 2 } else { 1 };
                    mount(&first, &route, 200, bytes.clone(), package_fetches).await;
                    let second = v3_upstream().await;
                    mount_flat(&second, nupkg(ID, VERSION), 0).await;
                    let (first_id, first_dir) =
                        super::virtual_federation_tests::link_remote_member(&fx, upstream_url, 1)
                            .await;
                    let (second_id, second_dir) =
                        super::virtual_federation_tests::link_remote_member(
                            &fx,
                            v3_index_url(&second),
                            2,
                        )
                        .await;
                    tdh::enable_proxy_scan(
                        &fx.pool,
                        if scan_parent { fx.repo_id } else { first_id },
                        "fail_closed",
                    )
                    .await;
                    let mut digests = Vec::new();
                    if let Some(vulnerable) = vulnerable {
                        digests.push(
                            tdh::seed_proxy_verdict(&fx.pool, &bytes, first_id, vulnerable).await,
                        );
                    }
                    for pulls in 1..=2 {
                        let (status, body, headers) =
                            pull_virtual(&fx, &state, &format!("v2/package/{ID}/{VERSION}")).await;
                        match vulnerable {
                            Some(true) => assert_scan_blocked(status, &body, FILE),
                            Some(false) => {
                                assert_eq!(
                                    status,
                                    StatusCode::OK,
                                    "{}",
                                    String::from_utf8_lossy(&body)
                                );
                                assert_eq!(&body[..], &bytes[..]);
                                assert_eq!(headers["X-AK-Scan"], "clean");
                            }
                            None => assert_eq!(status, StatusCode::LOCKED),
                        }
                        assert_eq!(
                            tdh::proxy_downloads_recorded(&fx.pool, first_id, cache_key).await,
                            if vulnerable == Some(false) { pulls } else { 0 },
                        );
                        assert!(second.received_requests().await.unwrap().is_empty());
                    }
                    if let Some(scans) = scans {
                        assert_eq!(scans.load(std::sync::atomic::Ordering::SeqCst), 1);
                    }
                    first.verify().await;
                    second.verify().await;
                    tdh::drop_proxy_verdicts(&fx.pool, &digests).await;
                    tdh::cleanup_member_repo(&fx.pool, first_id, &first_dir).await;
                    tdh::cleanup_member_repo(&fx.pool, second_id, &second_dir).await;
                    fx.teardown().await;
                }
            }
        }
    }

    #[tokio::test]
    async fn virtual_v2_scanning_member_with_a_slow_probe_is_skipped_without_a_second_fetch() {
        let Some((fx, state, _cache)) = virtual_fixture().await else {
            return;
        };
        let first = MockServer::start().await;
        Mock::given(method("GET"))
            .and(wpath("/api/v2/index.json"))
            .respond_with(ResponseTemplate::new(503).set_delay(std::time::Duration::from_secs(4)))
            .expect(1)
            .mount(&first)
            .await;
        mount(
            &first,
            &format!("/api/v2/package/{ID}/{VERSION}"),
            200,
            nupkg(ID, VERSION),
            0,
        )
        .await;
        let second = v3_upstream().await;
        let bytes = nupkg(ID, VERSION);
        mount_flat(&second, bytes.clone(), 1).await;
        let (first_id, first_dir) = super::virtual_federation_tests::link_remote_member(
            &fx,
            format!("{}/api/v2", first.uri()),
            1,
        )
        .await;
        let (second_id, second_dir) =
            super::virtual_federation_tests::link_remote_member(&fx, v3_index_url(&second), 2)
                .await;
        tdh::enable_proxy_scan(&fx.pool, first_id, "fail_closed").await;
        let (status, body, headers) =
            pull_virtual(&fx, &state, &format!("v2/package/{ID}/{VERSION}")).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(&body[..], &bytes[..]);
        assert!(headers.get("X-AK-Scan").is_none());
        assert_eq!(first.received_requests().await.unwrap().len(), 1);
        first.verify().await;
        second.verify().await;
        tdh::cleanup_member_repo(&fx.pool, first_id, &first_dir).await;
        tdh::cleanup_member_repo(&fx.pool, second_id, &second_dir).await;
        fx.teardown().await;
    }

    /// The common layout: hosted packages first, a scanning nuget.org proxy
    /// after. The hosted copy wins and the scanning member is never asked.
    #[tokio::test]
    async fn virtual_hosted_member_before_a_scanning_remote_serves_first() {
        const HOSTED: &[u8] = b"hosted widget nupkg #4102";
        let Some((fx, state, _cache)) = virtual_fixture().await else {
            return;
        };
        let (hosted_id, _key, hosted_dir) = tdh::create_repo(&fx.pool, "local", "nuget").await;
        tdh::link_virtual_member(&fx.pool, fx.repo_id, hosted_id, 1).await;
        tdh::grant_repo_access(&fx.pool, hosted_id, fx.user_id).await;
        super::virtual_member_authz_tests::seed_member_nupkg(
            &fx.pool,
            hosted_id,
            &hosted_dir,
            ID,
            VERSION,
            HOSTED,
            fx.user_id,
        )
        .await;
        let server = v3_upstream().await;
        mount_flat(&server, nupkg(ID, VERSION), 0).await;
        let (remote_id, remote_dir) =
            super::virtual_federation_tests::link_remote_member(&fx, v3_index_url(&server), 2)
                .await;
        tdh::enable_proxy_scan(&fx.pool, remote_id, "fail_closed").await;

        let (status, body, headers) = pull_virtual(&fx, &state, FLAT).await;
        assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
        assert_eq!(&body[..], HOSTED);
        assert!(headers.get("X-AK-Scan").is_none());

        server.verify().await;
        tdh::cleanup_member_repo(&fx.pool, hosted_id, &hosted_dir).await;
        tdh::cleanup_member_repo(&fx.pool, remote_id, &remote_dir).await;
        fx.teardown().await;
    }

    /// A scanning member that misses (404) or whose upstream fails (5xx)
    /// falls through to the next member, which serves unscanned.
    #[tokio::test]
    async fn virtual_scanning_member_miss_or_failure_falls_through() {
        for upstream_status in [404u16, 500] {
            let Some((fx, state, _cache)) = virtual_fixture().await else {
                return;
            };
            let first = v3_upstream().await;
            mount(
                &first,
                &format!("/flat/{ID}/{VERSION}/{FILE}"),
                upstream_status,
                Vec::new(),
                1..,
            )
            .await;
            let second = v3_upstream().await;
            let bytes = nupkg(ID, VERSION);
            mount_flat(&second, bytes.clone(), 1).await;
            let (first_id, first_dir) =
                super::virtual_federation_tests::link_remote_member(&fx, v3_index_url(&first), 1)
                    .await;
            let (second_id, second_dir) =
                super::virtual_federation_tests::link_remote_member(&fx, v3_index_url(&second), 2)
                    .await;
            tdh::enable_proxy_scan(&fx.pool, first_id, "fail_closed").await;

            let (status, body, headers) = pull_virtual(&fx, &state, FLAT).await;
            assert_eq!(status, StatusCode::OK, "{upstream_status}");
            assert_eq!(&body[..], &bytes[..], "{upstream_status}");
            assert!(headers.get("X-AK-Scan").is_none(), "{upstream_status}");

            second.verify().await;
            tdh::cleanup_member_repo(&fx.pool, first_id, &first_dir).await;
            tdh::cleanup_member_repo(&fx.pool, second_id, &second_dir).await;
            fx.teardown().await;
        }
    }

    /// A scanning member's verdict ends the walk on both routes: the next
    /// member, which holds the same coordinate, is never asked.
    #[tokio::test]
    async fn virtual_scanning_member_verdict_ends_the_walk_on_v3_and_v2() {
        let Some((fx, state, _cache)) = virtual_fixture().await else {
            return;
        };
        let first = v3_upstream().await;
        let bytes = nupkg(ID, VERSION);
        mount_flat(&first, bytes.clone(), 1).await;
        let second = v3_upstream().await;
        mount_flat(&second, nupkg(ID, VERSION), 0).await;
        let (first_id, first_dir) =
            super::virtual_federation_tests::link_remote_member(&fx, v3_index_url(&first), 1).await;
        let (second_id, second_dir) =
            super::virtual_federation_tests::link_remote_member(&fx, v3_index_url(&second), 2)
                .await;
        tdh::enable_proxy_scan(&fx.pool, first_id, "fail_open").await;
        let digest = tdh::seed_proxy_verdict(&fx.pool, &bytes, first_id, true).await;

        let (status, body, _) = pull_virtual(&fx, &state, FLAT).await;
        assert_scan_blocked(status, &body, FILE);
        let (status, body, _) =
            pull_virtual(&fx, &state, &format!("v2/package/{ID}/{VERSION}")).await;
        assert_scan_blocked(status, &body, FILE);

        first.verify().await;
        second.verify().await;
        tdh::drop_proxy_verdicts(&fx.pool, &[digest]).await;
        tdh::cleanup_member_repo(&fx.pool, first_id, &first_dir).await;
        tdh::cleanup_member_repo(&fx.pool, second_id, &second_dir).await;
        fx.teardown().await;
    }

    /// A scanning Virtual member whose upstream speaks V2 (Chocolatey):
    /// the package is gated, and a `.nuspec` request is that member's miss,
    /// cold and warm, never the package bytes.
    #[tokio::test]
    async fn virtual_v2_upstream_member_never_serves_the_package_as_another_file() {
        let Some((fx, state, _cache)) = virtual_fixture().await else {
            return;
        };
        let server = MockServer::start().await;
        let bytes = nupkg(ID, VERSION);
        mount(
            &server,
            &format!("/api/v2/package/{ID}/{VERSION}"),
            200,
            bytes.clone(),
            1,
        )
        .await;
        let (member_id, member_dir) = super::virtual_federation_tests::link_remote_member(
            &fx,
            format!("{}/api/v2", server.uri()),
            1,
        )
        .await;
        tdh::enable_proxy_scan(&fx.pool, member_id, "fail_open").await;
        let digest = tdh::seed_proxy_verdict(&fx.pool, &bytes, member_id, true).await;

        let nuspec = format!("v3/flatcontainer/{ID}/{VERSION}/{ID}.nuspec");
        let (status, _, _) = pull_virtual(&fx, &state, &nuspec).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "cold");
        let (status, body, _) = pull_virtual(&fx, &state, FLAT).await;
        assert_scan_blocked(status, &body, FILE);
        let (status, body, _) = pull_virtual(&fx, &state, &nuspec).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "warm");
        assert_ne!(&body[..], &bytes[..]);

        server.verify().await;
        tdh::drop_proxy_verdicts(&fx.pool, &[digest]).await;
        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;
    }

    /// The stricter policy wins: a fail-closed virtual scans a member that
    /// has no scan config of its own, and withholds an unscanned package.
    #[tokio::test]
    async fn virtual_policy_is_the_stricter_of_virtual_and_member() {
        let Some((fx, state, _cache)) = virtual_fixture().await else {
            return;
        };
        let server = v3_upstream().await;
        mount_flat(&server, nupkg(ID, VERSION), 1).await;
        let (member_id, member_dir) =
            super::virtual_federation_tests::link_remote_member(&fx, v3_index_url(&server), 1)
                .await;
        tdh::enable_proxy_scan(&fx.pool, fx.repo_id, "fail_closed").await;

        let (status, _, _) = pull_virtual(&fx, &state, FLAT).await;
        assert_eq!(status, StatusCode::LOCKED);
        assert_eq!(
            tdh::proxy_downloads_recorded(&fx.pool, member_id, FLAT).await,
            0
        );

        server.verify().await;
        tdh::cleanup_member_repo(&fx.pool, member_id, &member_dir).await;
        fx.teardown().await;
    }
}

/// #4365 item 1: NuGet `(cache_key, scannable)` decisions. The key is the
/// flat-container / V2 cache path the fetch already used.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod serve_key_4365_tests {
    use super::*;

    #[test]
    fn nuget_serve_key_table() {
        for (path, scannable) in [
            (
                "v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg",
                true,
            ),
            (
                "v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.snupkg",
                true,
            ),
            (
                "v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.nuspec",
                false,
            ),
            (
                "v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.NUSPEC",
                false,
            ),
            (
                "v3/flatcontainer/newtonsoft.json/13.0.1/unexpected.bin",
                true,
            ),
            ("v2/package/chocolatey/2.2.2/package.nupkg", true),
        ] {
            let got = nuget_proxy_serve_key(path);
            assert_eq!(got.cache_key, path, "{path}");
            assert_eq!(got.scannable, scannable, "{path}");
        }
        assert_eq!(
            flatcontainer_cache_path("a/1.0.0/a.1.0.0.nupkg"),
            "v3/flatcontainer/a/1.0.0/a.1.0.0.nupkg"
        );
        // A mixed-case id reaches the same lowercase key as every spelling of it.
        for id in ["Newtonsoft.Json", "NEWTONSOFT.JSON", "newtonsoft.json"] {
            assert_eq!(
                flatcontainer_cache_path(&flatcontainer_package_sub_path(
                    id,
                    "13.0.1",
                    "newtonsoft.json.13.0.1.nupkg"
                )),
                "v3/flatcontainer/newtonsoft.json/13.0.1/newtonsoft.json.13.0.1.nupkg",
                "{id}"
            );
        }
        assert_eq!(
            v2_package_cache_path("chocolatey", "2.2.2"),
            "v2/package/chocolatey/2.2.2/package.nupkg"
        );
    }
}

/// Archives with two entries at one path (see `services::archive_entry_paths`):
/// the format's reader takes the first copy and the scan extractor keeps the
/// last, so the gate establishes no identity for them.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod duplicate_entry_tests {
    use super::*;
    use crate::api::handlers::proxy_helpers::{identities_for_test, ProxyScanIdentity};
    use crate::api::handlers::test_db_helpers as dup_tdh;
    use crate::models::repository::RepositoryFormat as DupFormat;
    #[allow(unused_imports)]
    use crate::services::archive_entry_paths::test_support::{
        tar_bz2_with, tar_gz_with, tar_with, tar_zst_with, zip_with,
    };

    fn proxy_for_test() -> (
        tempfile::TempDir,
        std::sync::Arc<crate::services::proxy_service::ProxyService>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let proxy = dup_tdh::build_proxy_service_with_fs(
            dup_tdh::lazy_pool(),
            dir.path().to_str().unwrap(),
        );
        (dir, proxy)
    }

    fn established(identity: &ProxyScanIdentity) -> bool {
        matches!(identity, ProxyScanIdentity::Established(_))
    }

    fn unestablished(identity: &ProxyScanIdentity) -> bool {
        matches!(identity, ProxyScanIdentity::Unestablished)
    }

    #[tokio::test]
    async fn a_nupkg_with_two_nuspec_entries_is_not_established() {
        let (_dir, proxy) = proxy_for_test();
        let file = NugetScannedPackage {
            proxy: &proxy,
            id_lower: "demo",
            version: "1.0.0",
        };
        let nuspec = |id: &str, version: &str| {
            format!(
                "<?xml version=\"1.0\"?><package><metadata><id>{id}</id><version>{version}</version>\
                 <authors>a</authors><description>d</description></metadata></package>"
            )
            .into_bytes()
        };
        let (good, other) = (nuspec("Demo", "1.0.0"), nuspec("Other", "9.9.9"));
        let check =
            |bytes: &[u8]| identities_for_test(&file, DupFormat::Nuget, "demo.1.0.0.nupkg", bytes);
        // The exact-name reader reads the first; the extractor writes both
        // onto one file and keeps the second.
        let normalised = zip_with(&[
            ("Demo.nuspec", &good),
            ("lib/a.dll", b"x"),
            ("./Demo.nuspec", &other),
        ]);
        // One raw name twice: the zip reader keeps the last record, a client
        // that takes the first installs the other one.
        let repeated = zip_with(&[("Demo.nuspec", &other), ("Demo.nuspec", &good)]);
        for dup in [normalised, repeated] {
            let (own, gate) = check(&dup);
            assert!(established(&own));
            assert!(unestablished(&gate));
        }
        let single = zip_with(&[("Demo.nuspec", &good), ("lib/a.dll", b"x")]);
        assert!(established(&check(&single).1));
    }
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod hosted_serve_verification_4989_tests {
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::http::StatusCode;

    /// #4989 (#4323 remainder): the hosted NuGet download, V3 flat container
    /// and V2, verifies the stored bytes against the row. A corrupt object is the 502 `STORED_OBJECT_INTEGRITY` with none of
    /// its bytes, not a 200 under the checksum it was uploaded with.
    #[tokio::test]
    async fn hosted_download_refuses_a_corrupt_object_4989() {
        let Some(fx) = tdh::Fixture::setup("local", "nuget").await else {
            return;
        };
        tdh::seed_corrupt_artifact(
            &fx,
            "v4989/1.0.0/v4989.1.0.0.nupkg",
            "v4989",
            "1.0.0",
            "application/octet-stream",
            b"stored bytes 4989",
            b"stored bytes 498X",
        )
        .await;
        let key = fx.repo_key.clone();
        let send = |req| tdh::send(fx.router_with_auth(super::router()), req);
        let (get_0, body_0) = send(tdh::get(format!(
            "/{key}/v3/flatcontainer/v4989/1.0.0/v4989.1.0.0.nupkg"
        )))
        .await;
        let (head_0, _) = send(tdh::head(format!(
            "/{key}/v3/flatcontainer/v4989/1.0.0/v4989.1.0.0.nupkg"
        )))
        .await;
        let (get_1, body_1) = send(tdh::get(format!("/{key}/v2/package/v4989/1.0.0"))).await;
        let (head_1, _) = send(tdh::head(format!("/{key}/v2/package/v4989/1.0.0"))).await;
        fx.teardown().await;
        tdh::assert_integrity_refusal(get_0, &body_0, b"stored bytes 498X");
        assert_eq!(head_0, StatusCode::OK, "a HEAD reads and verifies nothing");
        tdh::assert_integrity_refusal(get_1, &body_1, b"stored bytes 498X");
        assert_eq!(head_1, StatusCode::OK, "a HEAD reads and verifies nothing");
    }
}

/// #7232: the Package Age Policy holds a Remote's package files, never the
/// documents a client resolves versions from.
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod age_policy_listing_7232_tests {
    use axum::body::to_bytes;
    use axum::http::StatusCode;
    use axum::response::Response;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use crate::api::handlers::test_db_helpers as tdh;

    fn http_date(at: chrono::DateTime<chrono::Utc>) -> String {
        at.format("%a, %d %b %Y %H:%M:%S GMT").to_string()
    }

    async fn mount_json(upstream: &MockServer, at: &str, body: serde_json::Value, modified: &str) {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(body.to_string())
                    .insert_header("content-type", "application/json")
                    .insert_header("last-modified", modified),
            )
            .mount(upstream)
            .await;
    }

    async fn enable_age_policy(fx: &tdh::Fixture, upstream_url: &str) {
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(upstream_url)
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .expect("point the remote at wiremock");
        sqlx::query(
            "INSERT INTO repository_config (repository_id, key, value) \
             VALUES ($1, 'quarantine_enabled', 'true'), \
                    ($1, 'quarantine_duration_minutes', '43200')",
        )
        .bind(fx.repo_id)
        .execute(&fx.pool)
        .await
        .expect("enable the Package Age Policy");
        crate::services::quarantine_service::invalidate_config_cache(fx.repo_id);
    }

    async fn teardown(fx: tdh::Fixture) {
        let _ = sqlx::query("DELETE FROM repository_config WHERE repository_id = $1")
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await;
        crate::services::quarantine_service::invalidate_config_cache(fx.repo_id);
        fx.teardown().await;
    }

    async fn status_and_body(resp: Result<Response, Response>) -> (StatusCode, String) {
        let resp = resp.unwrap_or_else(|r| r);
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 1 << 20)
            .await
            .unwrap_or_default();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    fn state_for(fx: &tdh::Fixture) -> crate::api::SharedState {
        let storage = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage);
        tdh::build_state_with_proxy(fx.pool.clone(), &storage, proxy)
    }

    /// nuget.org stamps the flat-container list and the registration with the
    /// newest release, so `awssdk.core` (a release a day) was never listed.
    #[tokio::test]
    async fn v3_version_list_and_registration_are_served_the_young_nupkg_held_db() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let now = http_date(chrono::Utc::now());
        let old = "Thu, 10 Sep 2020 02:30:11 GMT";
        let index = serde_json::json!({"version": "3.0.0", "resources": [
            {"@id": format!("{}/reg/", upstream.uri()), "@type": "RegistrationsBaseUrl"},
            {"@id": format!("{}/flat/", upstream.uri()), "@type": "PackageBaseAddress/3.0.0"},
        ]});
        mount_json(&upstream, "/v3/index.json", index, old).await;
        let versions = serde_json::json!({"versions": ["1.0.0", "2.0.0"]});
        mount_json(&upstream, "/flat/agepkg/index.json", versions, &now).await;
        let page = serde_json::json!({"count": 2, "items": []});
        mount_json(&upstream, "/reg/agepkg/index.json", page.clone(), &now).await;
        mount_json(&upstream, "/reg/agepkg/page/1.0.0/2.0.0.json", page, &now).await;
        Mock::given(method("GET"))
            .and(path("/flat/agepkg/2.0.0/agepkg.2.0.0.nupkg"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_bytes(b"PK\x03\x04-young".as_ref())
                    .insert_header("content-type", "application/octet-stream")
                    .insert_header("last-modified", now.as_str()),
            )
            .mount(&upstream)
            .await;
        enable_age_policy(&fx, &format!("{}/v3/index.json", upstream.uri())).await;
        let state = state_for(&fx);
        let base = || crate::api::extractors::RequestBaseUrl("https://ak.example".to_string());

        let list = status_and_body(
            super::flatcontainer_versions(
                axum::extract::State(state.clone()),
                axum::Extension(None),
                axum::extract::Path((fx.repo_key.clone(), "agepkg".to_string())),
            )
            .await,
        )
        .await;
        let registration = status_and_body(
            super::registration_index(
                axum::extract::State(state.clone()),
                axum::Extension(None),
                axum::extract::Path((fx.repo_key.clone(), "agepkg".to_string())),
                base(),
            )
            .await,
        )
        .await;
        let page = status_and_body(
            super::registration_subresource(
                axum::extract::State(state.clone()),
                axum::Extension(None),
                axum::extract::Path((
                    fx.repo_key.clone(),
                    "agepkg".to_string(),
                    "page/1.0.0/2.0.0.json".to_string(),
                )),
                base(),
            )
            .await,
        )
        .await;
        let nupkg = status_and_body(
            super::flatcontainer_download(
                axum::extract::State(state.clone()),
                axum::Extension(tdh::admin_auth_ext()),
                axum::extract::Path((
                    fx.repo_key.clone(),
                    "agepkg".to_string(),
                    "2.0.0".to_string(),
                    "agepkg.2.0.0.nupkg".to_string(),
                )),
                Default::default(),
            )
            .await,
        )
        .await;
        teardown(fx).await;

        assert_eq!(list.0, StatusCode::OK, "{}", list.1);
        assert!(list.1.contains("1.0.0"), "{}", list.1);
        assert_eq!(registration.0, StatusCode::OK, "{}", registration.1);
        assert_eq!(page.0, StatusCode::OK, "{}", page.1);
        assert_eq!(
            nupkg.0,
            StatusCode::CONFLICT,
            "the young package stays held"
        );
    }

    /// A service index the upstream redeployed inside the window held every
    /// request the remote answers.
    #[tokio::test]
    async fn v3_service_index_is_not_held_db() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let now = http_date(chrono::Utc::now());
        let index = serde_json::json!({"version": "3.0.0", "resources": [
            {"@id": format!("{}/flat/", upstream.uri()), "@type": "PackageBaseAddress/3.0.0"},
        ]});
        mount_json(&upstream, "/v3/index.json", index, &now).await;
        let versions = serde_json::json!({"versions": ["1.0.0"]});
        let old = "Thu, 10 Sep 2020 02:30:11 GMT";
        mount_json(&upstream, "/flat/agepkg/index.json", versions, old).await;
        enable_age_policy(&fx, &format!("{}/v3/index.json", upstream.uri())).await;
        let state = state_for(&fx);

        let list = status_and_body(
            super::flatcontainer_versions(
                axum::extract::State(state),
                axum::Extension(None),
                axum::extract::Path((fx.repo_key.clone(), "agepkg".to_string())),
            )
            .await,
        )
        .await;
        teardown(fx).await;

        assert_eq!(list.0, StatusCode::OK, "{}", list.1);
    }

    /// Chocolatey and the PowerShell Gallery speak V2, where the version list
    /// is a `FindPackagesById()` feed the upstream dates with its last publish.
    #[tokio::test]
    async fn v2_find_packages_by_id_is_not_held_db() {
        let Some(fx) = tdh::Fixture::setup("remote", "chocolatey").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let now = http_date(chrono::Utc::now());
        let feed = format!(
            r#"<feed xml:base="{up}/"><entry><id>{up}/Packages(Id='agepkg',Version='1.0.0')</id><content type="application/zip" src="{up}/package/agepkg/1.0.0"/><m:properties xmlns:m="m" xmlns:d="d"><d:Id>agepkg</d:Id><d:Version>1.0.0</d:Version></m:properties></entry></feed>"#,
            up = upstream.uri()
        );
        Mock::given(method("GET"))
            .and(path("/FindPackagesById()"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(feed)
                    .insert_header("content-type", "application/atom+xml")
                    .insert_header("last-modified", now.as_str()),
            )
            .mount(&upstream)
            .await;
        enable_age_policy(&fx, &upstream.uri()).await;
        let state = state_for(&fx);

        let feed = status_and_body(
            super::v2_odata(
                axum::extract::State(state.clone()),
                axum::extract::Extension(None),
                axum::extract::Path((fx.repo_key.clone(), "FindPackagesById()".to_string())),
                axum::extract::RawQuery(Some("id='agepkg'".to_string())),
                crate::api::extractors::RequestBaseUrl("https://ak.example".to_string()),
                Default::default(),
            )
            .await,
        )
        .await;
        let list = status_and_body(
            super::flatcontainer_versions(
                axum::extract::State(state),
                axum::Extension(None),
                axum::extract::Path((fx.repo_key.clone(), "agepkg".to_string())),
            )
            .await,
        )
        .await;
        teardown(fx).await;

        assert_eq!(feed.0, StatusCode::OK, "{}", feed.1);
        assert_eq!(list.0, StatusCode::OK, "{}", list.1);
        assert!(list.1.contains("1.0.0"), "{}", list.1);
    }

    /// The V2 feed key is exempt, so a dot segment must not let the upstream
    /// answer with a package under it.
    #[tokio::test]
    async fn v2_odata_refuses_dot_segments_db() {
        let Some(fx) = tdh::Fixture::setup("remote", "chocolatey").await else {
            return;
        };
        let upstream = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/package/agepkg/2.0.0"))
            .respond_with(ResponseTemplate::new(200).set_body_bytes(b"PK-young".as_ref()))
            .expect(0)
            .mount(&upstream)
            .await;
        enable_age_policy(&fx, &upstream.uri()).await;
        let state = state_for(&fx);
        let mut statuses = Vec::new();
        for odata in [
            "FindPackagesById()/../package/agepkg/2.0.0",
            "FindPackagesById()/%2E%2E/package/agepkg/2.0.0",
            "FindPackagesById()/./x",
        ] {
            let resp = super::v2_odata(
                axum::extract::State(state.clone()),
                axum::extract::Extension(None),
                axum::extract::Path((fx.repo_key.clone(), odata.to_string())),
                axum::extract::RawQuery(Some("id='agepkg'".to_string())),
                crate::api::extractors::RequestBaseUrl("https://ak.example".to_string()),
                Default::default(),
            )
            .await;
            statuses.push(status_and_body(resp).await.0);
        }
        teardown(fx).await;

        assert_eq!(statuses, vec![StatusCode::BAD_REQUEST; 3]);
    }
}

#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod curation_version_order_tests {
    use crate::api::handlers::test_db_helpers::assert_block_rule_covers_prerelease;

    #[tokio::test]
    async fn a_block_rule_below_a_release_covers_its_prereleases_v3() {
        assert_block_rule_covers_prerelease(
            "nuget",
            super::router,
            "acme.widget",
            |key, version| {
                format!("/{key}/v3/flatcontainer/acme.widget/{version}/acme.widget.{version}.nupkg")
            },
            "2.0.0",
            "2.0.0-beta1",
        )
        .await;
    }

    #[tokio::test]
    async fn a_block_rule_below_a_release_covers_its_prereleases_v2() {
        for format in ["nuget", "chocolatey", "powershell"] {
            assert_block_rule_covers_prerelease(
                format,
                super::router,
                "acme.widget",
                |key, version| format!("/{key}/v2/package/Acme.Widget/{version}"),
                "2.0.0",
                "2.0.0-beta1",
            )
            .await;
        }
    }
}

/// #6645: an upstream whose service index names registrations but no
/// `PackageBaseAddress` (GitLab's group-level NuGet endpoint) is served through
/// the flat container from its registrations.
#[allow(clippy::disallowed_methods)]
// streaming-invariant: test module exempt — buffering response bodies in test assertions is not an artifact path (#1608)
#[cfg(ak_test_shard = "handlers-3")]
#[cfg(test)]
mod registration_only_upstream_6645_tests {
    use super::*;
    use crate::api::handlers::test_db_helpers as tdh;
    use axum::body::to_bytes;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn gitlab_group_index(base: &str) -> serde_json::Value {
        serde_json::json!({"version": "3.0.0", "resources": [
            {"@id": format!("{base}/query"), "@type": "SearchQueryService"},
            {"@id": format!("{base}/metadata/"), "@type": "RegistrationsBaseUrl"},
        ]})
    }

    fn leaf(base: &str, version: &str) -> serde_json::Value {
        serde_json::json!({
            "@id": format!("{base}/metadata/demo.pkg/{version}.json"),
            "catalogEntry": {"id": "Demo.Pkg", "version": version},
            "packageContent": format!("{base}/projects/7/download/Demo.Pkg/{version}/demo.pkg.{version}.nupkg"),
        })
    }

    #[test]
    fn registrations_without_a_flat_container_are_detected() {
        let resources = parse_upstream_resources(&gitlab_group_index("https://feed.example"));
        assert!(lacks_flat_container(&resources));
        let with_flat = parse_upstream_resources(&serde_json::json!({"resources": [
            {"@id": "https://f.example/reg/", "@type": "RegistrationsBaseUrl/3.6.0"},
            {"@id": "https://f.example/flat/", "@type": "PackageBaseAddress/3.0.0"},
        ]}));
        assert!(!lacks_flat_container(&with_flat));
        let neither = parse_upstream_resources(&serde_json::json!({"resources": []}));
        assert!(!lacks_flat_container(&neither), "nothing to build it from");
    }

    #[test]
    fn inline_pages_give_every_leaf_and_the_leaf_without_a_catalog_entry_too() {
        let index = serde_json::json!({"items": [
            {"@id": "p1", "items": [leaf("https://f.example", "1.0.0"), leaf("https://f.example", "2.0.0-Beta+Build5")]},
            {"@id": "p2", "items": [{"version": "3.0.0"}, {"nothing": true}]},
        ]});
        let parsed = parse_registration_index(&index);
        let versions: Vec<&str> = parsed.leaves.iter().map(|l| l.version.as_str()).collect();
        assert_eq!(versions, ["1.0.0", "2.0.0-beta", "3.0.0"]);
        assert!(parsed.linked_pages.is_empty());
        assert_eq!(
            parsed.leaves[0].package_content.as_deref(),
            Some("https://f.example/projects/7/download/Demo.Pkg/1.0.0/demo.pkg.1.0.0.nupkg")
        );
        assert_eq!(parsed.leaves[2].package_content, None);
    }

    #[test]
    fn a_page_without_items_is_linked_and_its_document_holds_the_leaves() {
        let index = serde_json::json!({"items": [
            {"@id": "https://f.example/metadata/demo.pkg/page/1.0.0/1.9.0.json", "lower": "1.0.0"},
            {"@id": "https://f.example/metadata/demo.pkg/page/2.0.0/2.0.0.json", "items": [leaf("https://f.example", "2.0.0")]},
        ]});
        let parsed = parse_registration_index(&index);
        assert_eq!(
            parsed.linked_pages,
            ["https://f.example/metadata/demo.pkg/page/1.0.0/1.9.0.json"]
        );
        assert_eq!(parsed.leaves.len(), 1);
        let page = serde_json::json!({"items": [leaf("https://f.example", "1.0.0"), leaf("https://f.example", "1.5.0")]});
        assert_eq!(parse_registration_page(&page).len(), 2);
        assert!(parse_registration_page(&serde_json::json!({})).is_empty());
        assert_eq!(
            parse_registration_index(&serde_json::json!({})),
            RegistrationIndex::default()
        );
    }

    #[test]
    fn a_leaf_with_a_hostile_catalog_entry_is_not_rewritten() {
        let ak_flat = "https://ak.example/nuget/r/v3/flatcontainer";
        let mut leaf = serde_json::json!({
            "packageContent": "https://up.example/download/pkg/1.0.0/pkg.1.0.0.nupkg",
            "catalogEntry": {"id": "../../evil", "version": "1.0.0"}
        });
        assert!(
            registration_package_content_url(leaf.as_object().unwrap(), ak_flat).is_none(),
            "a path-traversing id must not be rewritten into an AK URL"
        );
        rewrite_registration_package_content(&mut leaf, ak_flat);
        assert_eq!(
            leaf["packageContent"], "https://up.example/download/pkg/1.0.0/pkg.1.0.0.nupkg",
            "an invalid leaf stays untouched"
        );

        let bad_version = serde_json::json!({
            "packageContent": "https://up.example/download/pkg/1.0.0/pkg.1.0.0.nupkg",
            "catalogEntry": {"id": "Demo.Pkg", "version": "1.0.0/../../x"}
        });
        assert!(
            registration_package_content_url(bad_version.as_object().unwrap(), ak_flat).is_none(),
            "a version with path characters must not be rewritten"
        );

        let dot_version = serde_json::json!({
            "packageContent": "https://up.example/download/pkg/./pkg...nupkg",
            "catalogEntry": {"id": "Demo.Pkg", "version": ".."}
        });
        assert!(
            registration_package_content_url(dot_version.as_object().unwrap(), ak_flat).is_none(),
            "dot-segment versions must not be rewritten"
        );
    }

    #[test]
    fn a_linked_page_is_cached_under_a_key_of_its_own_url() {
        let reg = "https://f.example/metadata/";
        let first = registration_page_cache_path(reg, "demo.pkg", "https://f.example/a/1.json");
        let again = registration_page_cache_path(reg, "demo.pkg", "https://f.example/a/1.json");
        let other = registration_page_cache_path(reg, "demo.pkg", "https://f.example/a/2.json");
        assert_eq!(first, again);
        assert_ne!(first, other);
        assert!(first.starts_with("v3/registration-page/demo.pkg/") && first.ends_with(".json"));
        assert!(
            !first.contains(".."),
            "the URL never reaches the key: {first}"
        );
        let dotted = registration_page_cache_path(
            reg,
            "demo.pkg",
            "https://f.example/metadata/demo.pkg/../other/1.json",
        );
        assert!(
            dotted.starts_with("v3/registration-page/demo.pkg/"),
            "{dotted}"
        );
    }

    #[test]
    fn a_page_under_the_registration_shares_the_registration_route_key() {
        let page = "https://f.example/metadata/demo.pkg/page/1.0.0/1.9.0.json";
        let key = "v3/registration/demo.pkg/page/1.0.0/1.9.0.json";
        assert_eq!(
            registration_page_cache_path("https://f.example/metadata/", "demo.pkg", page),
            key
        );
        assert_eq!(
            registration_page_cache_path("https://f.example/metadata", "demo.pkg", page),
            key
        );
    }

    /// Mount the index and the registration of `Demo.Pkg` of a GitLab-like
    /// feed, with the packages under `/projects/7/download/`.
    async fn mount_feed(upstream: &MockServer, registration: serde_json::Value, nupkg: &[u8]) {
        let base = upstream.uri();
        let json = |body: serde_json::Value| {
            ResponseTemplate::new(200)
                .insert_header("content-type", "application/json")
                .set_body_string(body.to_string())
        };
        Mock::given(method("GET"))
            .and(path("/v3/index.json"))
            .respond_with(json(gitlab_group_index(&base)))
            .mount(upstream)
            .await;
        Mock::given(method("GET"))
            .and(path("/metadata/demo.pkg/index.json"))
            .respond_with(json(registration))
            .mount(upstream)
            .await;
        Mock::given(method("GET"))
            .and(path(
                "/projects/7/download/Demo.Pkg/1.0.0/demo.pkg.1.0.0.nupkg",
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/octet-stream")
                    .set_body_bytes(nupkg.to_vec()),
            )
            .mount(upstream)
            .await;
    }

    async fn remote_state(fx: &tdh::Fixture, upstream: &MockServer) -> SharedState {
        sqlx::query("UPDATE repositories SET upstream_url = $1 WHERE id = $2")
            .bind(format!("{}/v3/index.json", upstream.uri()))
            .bind(fx.repo_id)
            .execute(&fx.pool)
            .await
            .unwrap();
        let storage_path = fx.storage_dir.to_str().unwrap().to_string();
        let proxy = tdh::build_proxy_service_with_fs(fx.pool.clone(), &storage_path);
        tdh::build_state_with_proxy(fx.pool.clone(), &storage_path, proxy)
    }

    async fn versions_of(fx: &tdh::Fixture, state: &SharedState, id: &str) -> (StatusCode, String) {
        let resp = super::flatcontainer_versions(
            axum::extract::State(state.clone()),
            axum::Extension(tdh::admin_auth_ext()),
            axum::extract::Path((fx.repo_key.clone(), id.to_string())),
        )
        .await;
        let resp = resp.unwrap_or_else(|r| r);
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        (status, String::from_utf8_lossy(&body).to_string())
    }

    async fn download_of(
        fx: &tdh::Fixture,
        state: &SharedState,
        version: &str,
    ) -> (StatusCode, Vec<u8>) {
        let resp = super::flatcontainer_download(
            axum::extract::State(state.clone()),
            axum::Extension(tdh::admin_auth_ext()),
            axum::extract::Path((
                fx.repo_key.clone(),
                "Demo.Pkg".to_string(),
                version.to_string(),
                format!("demo.pkg.{version}.nupkg"),
            )),
            Default::default(),
        )
        .await;
        let resp = resp.unwrap_or_else(|r| r);
        let status = resp.status();
        (
            status,
            to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec(),
        )
    }

    #[tokio::test]
    async fn the_version_list_is_built_from_the_registrations_and_the_package_from_its_leaf() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let base = upstream.uri();
        let nupkg = b"PK\x03\x04-registration-only-nupkg";
        let registration = serde_json::json!({"items": [{"@id": "p", "items": [leaf(&base, "2.0.0"), leaf(&base, "1.0.0")]}]});
        mount_feed(&upstream, registration, nupkg).await;
        let state = remote_state(&fx, &upstream).await;

        let (versions_status, versions) = versions_of(&fx, &state, "demo.pkg").await;
        let (download_status, download) = download_of(&fx, &state, "1.0.0").await;
        let (missing_status, _) = download_of(&fx, &state, "9.9.9").await;
        let requested: Vec<String> = upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        fx.teardown().await;

        assert_eq!(versions_status, StatusCode::OK, "{versions}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&versions).unwrap(),
            serde_json::json!({"versions": ["1.0.0", "2.0.0"]}),
            "oldest first, whatever order the registration lists them in"
        );
        assert_eq!(download_status, StatusCode::OK);
        assert_eq!(
            download, nupkg,
            "the package comes from the leaf's packageContent"
        );
        assert_eq!(
            missing_status,
            StatusCode::NOT_FOUND,
            "a version the leaves do not list"
        );
        assert!(
            requested
                .iter()
                .all(|p| !p.contains("/flat/") && !p.contains("flatcontainer")),
            "no flat container is asked for; upstream saw {requested:?}"
        );
    }

    #[tokio::test]
    async fn the_registration_ak_serves_points_package_content_at_its_flat_container() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let base = upstream.uri();
        let registration = serde_json::json!({
            "items": [{"@id": "p", "items": [leaf(&base, "1.0.0")]}]
        });
        mount_feed(&upstream, registration, b"x").await;
        let state = remote_state(&fx, &upstream).await;
        let repo_key = fx.repo_key.clone();

        let resp = super::registration_index(
            axum::extract::State(state),
            axum::Extension(tdh::admin_auth_ext()),
            axum::extract::Path((repo_key.clone(), "Demo.Pkg".to_string())),
            crate::api::extractors::RequestBaseUrl("https://ak.example".to_string()),
        )
        .await;
        let resp = resp.unwrap_or_else(|r| r);
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        let document: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let up_uri = upstream.uri();
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let expected = format!(
            "https://ak.example/nuget/{repo_key}/v3/flatcontainer/demo.pkg/1.0.0/demo.pkg.1.0.0.nupkg"
        );
        assert_eq!(
            document["items"][0]["items"][0]["packageContent"], expected,
            "the served registration must send the download through AK: {document}"
        );
        assert!(
            !body
                .windows(up_uri.len())
                .any(|window| window == up_uri.as_bytes()),
            "no upstream host may leak to the client: {document}"
        );
    }

    #[tokio::test]
    async fn a_standalone_leaf_points_package_content_at_the_flat_container() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let base = upstream.uri();
        mount_feed(&upstream, serde_json::json!({"items": []}), b"x").await;
        let mut document = leaf(&base, "1.0.0");
        document["catalogEntry"] = serde_json::json!(format!("{base}/catalog/demo.pkg.1.0.0.json"));
        Mock::given(method("GET"))
            .and(path("/metadata/demo.pkg/1.0.0.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(document.to_string()),
            )
            .mount(&upstream)
            .await;
        let state = remote_state(&fx, &upstream).await;
        let repo_key = fx.repo_key.clone();

        let resp = super::registration_subresource(
            axum::extract::State(state),
            axum::Extension(tdh::admin_auth_ext()),
            axum::extract::Path((
                repo_key.clone(),
                "Demo.Pkg".to_string(),
                "1.0.0.json".to_string(),
            )),
            crate::api::extractors::RequestBaseUrl("https://ak.example".to_string()),
        )
        .await;
        let resp = resp.unwrap_or_else(|r| r);
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        let served: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            served["packageContent"],
            format!(
                "https://ak.example/nuget/{repo_key}/v3/flatcontainer/demo.pkg/1.0.0/demo.pkg.1.0.0.nupkg"
            ),
            "{served}"
        );
    }

    #[tokio::test]
    async fn linked_registration_pages_are_followed_on_the_upstream_origin_only() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let base = upstream.uri();
        let registration = serde_json::json!({"items": [
            {"@id": format!("{base}/metadata/demo.pkg/page/1.json")},
        ]});
        mount_feed(&upstream, registration, b"x").await;
        Mock::given(method("GET"))
            .and(path("/metadata/demo.pkg/page/1.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(
                        serde_json::json!({"items": [leaf(&base, "1.0.0"), leaf(&base, "1.1.0")]})
                            .to_string(),
                    ),
            )
            .mount(&upstream)
            .await;
        let state = remote_state(&fx, &upstream).await;
        let (status, versions) = versions_of(&fx, &state, "demo.pkg").await;
        fx.teardown().await;
        assert_eq!(status, StatusCode::OK, "{versions}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&versions).unwrap(),
            serde_json::json!({"versions": ["1.0.0", "1.1.0"]})
        );

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let registration =
            serde_json::json!({"items": [{"@id": "http://other.invalid/page/1.json"}]});
        mount_feed(&upstream, registration, b"x").await;
        let state = remote_state(&fx, &upstream).await;
        let (off_origin, body) = versions_of(&fx, &state, "demo.pkg").await;
        fx.teardown().await;
        assert_eq!(off_origin, StatusCode::BAD_GATEWAY);
        // An unreachable host answers 502 too, so only the message proves the
        // page was refused rather than requested.
        assert!(body.contains("off the configured upstream host"), "{body}");
    }

    /// The registration route caches these documents decoded under the same
    /// keys, so this reader has to decode a compressed one as well (#7485).
    #[tokio::test]
    async fn compressed_registrations_and_pages_are_decoded() {
        use super::remote_discovery_tests::mount_gzip_registration;

        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let base = upstream.uri();
        // Mounted first, so it answers instead of the plain index below.
        mount_gzip_registration(
            &upstream,
            "/metadata/demo.pkg/index.json",
            serde_json::json!({"items": [
                {"@id": format!("{base}/metadata/demo.pkg/page/1.json")},
            ]}),
        )
        .await;
        mount_gzip_registration(
            &upstream,
            "/metadata/demo.pkg/page/1.json",
            serde_json::json!({"items": [leaf(&base, "1.0.0")]}),
        )
        .await;
        mount_feed(&upstream, serde_json::json!({"items": []}), b"nupkg").await;
        let state = remote_state(&fx, &upstream).await;

        let (status, versions) = versions_of(&fx, &state, "demo.pkg").await;
        let (download_status, _) = download_of(&fx, &state, "1.0.0").await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK, "{versions}");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&versions).unwrap(),
            serde_json::json!({"versions": ["1.0.0"]})
        );
        assert_eq!(download_status, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_download_reads_no_linked_page_beyond_the_one_with_the_version() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let base = upstream.uri();
        let registration = serde_json::json!({"items": [
            {"@id": format!("{base}/metadata/demo.pkg/page/1.json")},
            {"@id": format!("{base}/metadata/demo.pkg/page/2.json")},
        ]});
        mount_feed(&upstream, registration, b"nupkg").await;
        Mock::given(method("GET"))
            .and(path("/metadata/demo.pkg/page/1.json"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("content-type", "application/json")
                    .set_body_string(
                        serde_json::json!({"items": [leaf(&base, "1.0.0")]}).to_string(),
                    ),
            )
            .mount(&upstream)
            .await;
        let state = remote_state(&fx, &upstream).await;

        let (status, _) = download_of(&fx, &state, "1.0.0").await;
        let requested: Vec<String> = upstream
            .received_requests()
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| r.url.path().to_string())
            .collect();
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        assert!(
            !requested.iter().any(|p| p.ends_with("/page/2.json")),
            "upstream saw {requested:?}"
        );
    }

    #[tokio::test]
    async fn a_package_content_url_on_another_host_is_refused() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let foreign = serde_json::json!({
            "catalogEntry": {"version": "1.0.0"},
            "packageContent": "http://other.invalid/demo.pkg.1.0.0.nupkg",
        });
        let registration = serde_json::json!({"items": [{"@id": "p", "items": [foreign]}]});
        mount_feed(&upstream, registration, b"x").await;
        let state = remote_state(&fx, &upstream).await;
        let (status, body) = download_of(&fx, &state, "1.0.0").await;
        fx.teardown().await;
        assert_eq!(status, StatusCode::BAD_GATEWAY);
        assert!(
            String::from_utf8_lossy(&body).contains("off the configured upstream host"),
            "{}",
            String::from_utf8_lossy(&body)
        );
    }

    async fn v2_get(
        fx: &tdh::Fixture,
        state: &SharedState,
        odata: &str,
        query: Option<&str>,
    ) -> (StatusCode, Vec<u8>) {
        let resp = super::v2_odata(
            axum::extract::State(state.clone()),
            axum::Extension(tdh::admin_auth_ext()),
            axum::extract::Path((fx.repo_key.clone(), odata.to_string())),
            axum::extract::RawQuery(query.map(str::to_string)),
            crate::api::extractors::RequestBaseUrl("https://ak.example".to_string()),
            Default::default(),
        )
        .await;
        let resp = resp.unwrap_or_else(|r| r);
        let status = resp.status();
        (
            status,
            to_bytes(resp.into_body(), 1 << 20).await.unwrap().to_vec(),
        )
    }

    #[tokio::test]
    async fn a_v2_client_downloads_the_versions_it_is_offered() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let base = upstream.uri();
        let nupkg = b"PK\x03\x04-v2-client-nupkg";
        let registration =
            serde_json::json!({"items": [{"@id": "p", "items": [leaf(&base, "1.0.0")]}]});
        mount_feed(&upstream, registration, nupkg).await;
        let state = remote_state(&fx, &upstream).await;

        let (list_status, feed) =
            v2_get(&fx, &state, "FindPackagesById()", Some("id='Demo.Pkg'")).await;
        let (download_status, download) = v2_get(&fx, &state, "package/Demo.Pkg/1.0.0", None).await;
        let repo_key = fx.repo_key.clone();
        fx.teardown().await;

        let feed = String::from_utf8_lossy(&feed);
        assert_eq!(list_status, StatusCode::OK, "{feed}");
        assert!(
            feed.contains(&format!("/nuget/{repo_key}/v2/package/Demo.Pkg/1.0.0")),
            "{feed}"
        );
        assert_eq!(
            download_status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&download)
        );
        assert_eq!(download, nupkg);
    }

    #[tokio::test]
    async fn a_short_upstream_version_is_listed_and_downloaded_in_its_normalized_form() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let base = upstream.uri();
        let mut short = leaf(&base, "1.0");
        short["packageContent"] = leaf(&base, "1.0.0")["packageContent"].clone();
        let registration = serde_json::json!({"items": [{"@id": "p", "items": [short]}]});
        mount_feed(&upstream, registration, b"nupkg").await;
        let state = remote_state(&fx, &upstream).await;

        let (_, versions) = versions_of(&fx, &state, "demo.pkg").await;
        let (download_status, _) = download_of(&fx, &state, "1.0.0").await;
        fx.teardown().await;

        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&versions).unwrap(),
            serde_json::json!({"versions": ["1.0.0"]})
        );
        assert_eq!(download_status, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_virtual_repository_lists_the_versions_of_a_registration_only_member() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        let base = upstream.uri();
        let registration =
            serde_json::json!({"items": [{"@id": "p", "items": [leaf(&base, "1.0.0")]}]});
        mount_feed(&upstream, registration, b"x").await;
        let state = remote_state(&fx, &upstream).await;
        let (virtual_id, virtual_key, virtual_dir) =
            tdh::create_repo(&fx.pool, "virtual", "nuget").await;
        tdh::link_virtual_member(&fx.pool, virtual_id, fx.repo_id, 1).await;

        let resp = super::flatcontainer_versions(
            axum::extract::State(state),
            axum::Extension(tdh::admin_auth_ext()),
            axum::extract::Path((virtual_key, "demo.pkg".to_string())),
        )
        .await;
        let resp = resp.unwrap_or_else(|r| r);
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 1 << 20).await.unwrap();
        tdh::cleanup_member_repo(&fx.pool, virtual_id, &virtual_dir).await;
        fx.teardown().await;

        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"versions": ["1.0.0"]})
        );
    }

    #[tokio::test]
    async fn a_package_the_registrations_do_not_have_is_not_found() {
        let Some(fx) = tdh::Fixture::setup("remote", "nuget").await else {
            return;
        };
        let upstream = MockServer::start().await;
        mount_feed(&upstream, serde_json::json!({"items": []}), b"x").await;
        let state = remote_state(&fx, &upstream).await;
        let (empty, _) = versions_of(&fx, &state, "demo.pkg").await;
        let (unknown, _) = versions_of(&fx, &state, "no.such.pkg").await;
        fx.teardown().await;
        assert_eq!(empty, StatusCode::NOT_FOUND);
        assert_eq!(unknown, StatusCode::NOT_FOUND);
    }
}
