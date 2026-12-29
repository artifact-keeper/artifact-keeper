//! Which member of a virtual repository owns a name, and which members may
//! serve it: the dependency-confusion guards shared by the format routes and
//! the MCP pin check.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::{map_db_err, AppError};
use crate::formats::pypi::PypiHandler;
use crate::models::repository::RepositoryType;
use crate::services::virtual_members::{non_remote_leaf_ids, virtual_member_ranks, ExpandedMember};

/// [`virtual_non_remote_owns_name_version`] over the non-Remote leaves of an
/// expansion the caller already holds ([`non_remote_leaf_ids`]), so one
/// decision expands the Virtual once (#5537).
#[allow(clippy::result_large_err)]
pub(crate) async fn non_remote_ids_own_name_version(
    db: &PgPool,
    virtual_repo_id: Uuid,
    non_remote_ids: &[Uuid],
    package_name: &str,
    version: Option<&str>,
    format: &str,
) -> Result<bool, Response> {
    if non_remote_ids.is_empty() {
        return Ok(false);
    }

    // Name-only fallback (original behaviour): any local version of the name
    // suppresses the proxy. Single round trip with a LIMIT 1 short-circuit.
    let Some(version) = version else {
        let exists = sqlx::query(
            "SELECT 1 FROM artifacts \
             WHERE repository_id = ANY($1) \
               AND is_deleted = false \
               AND LOWER(name) = LOWER($2) \
             LIMIT 1",
        )
        .bind(non_remote_ids)
        .bind(package_name)
        .fetch_optional(db)
        .await
        .map_err(|e| shadowing_guard_db_err(virtual_repo_id, format, e))?;
        return Ok(exists.is_some());
    };

    // Version-aware path. The requested version is parsed from the filename
    // while `artifacts.version` is the upload-metadata version, and neither is
    // PEP 440-canonical for legacy rows, so exact SQL equality both leaks
    // (false negative) and 404s (false positive). Compare canonically in Rust:
    // fetch the local versions for this name and match `1.0`==`1.0.0` etc.
    let stored_versions: Vec<String> = sqlx::query_scalar(
        "SELECT version FROM artifacts \
         WHERE repository_id = ANY($1) \
           AND is_deleted = false \
           AND LOWER(name) = LOWER($2) \
           AND version IS NOT NULL",
    )
    .bind(non_remote_ids)
    .bind(package_name)
    .fetch_all(db)
    .await
    .map_err(|e| shadowing_guard_db_err(virtual_repo_id, format, e))?;

    Ok(pypi_version_owned(version, &stored_versions))
}

/// Exact-version variant of the npm shadowing guard, made priority-aware by
/// #3955: returns `Some(min_priority)` — the smallest
/// `virtual_repo_members.priority` among the non-Remote members owning this
/// exact `name@version` — or `None` when no non-Remote member owns it.
/// (`artifacts.version` holds the exact string npm published: `1.0.0` and
/// `1.0.0-next.3` are distinct versions, compared byte-for-byte.)
///
/// The caller must then decide suppression PER REMOTE MEMBER, exactly as the
/// PyPI PEP 708 isolation does (#2311, see [`pypi_virtual_isolates_name`]): a
/// Remote member `R` is suppressed only when an owning non-Remote member
/// OUTRANKS it (`min_priority < R.priority`). A Remote member ranked at or
/// above every owner still surfaces — the operator explicitly placed the
/// upstream there, and the merged packument (#2844) already advertises that
/// winner's `dist.integrity` for the version. Suppressing it anyway made the
/// two legs of the virtual disagree: the packument pointed npm at the
/// upstream's SRI digest while the tarball route served the hosted member's
/// bytes, and npm failed with EINTEGRITY (#3955).
///
/// The version-aware shape (rather than name-only) is #3646's: a hosted
/// member holding one fork build of a name suppresses Remote members only
/// for the version it actually owns, so every upstream version the merged
/// packument advertises stays downloadable.
///
/// `non_remote_ids` are the Virtual's non-Remote leaves, from an expansion
/// the caller already holds ([`non_remote_leaf_ids`]), so one decision
/// expands the Virtual once (#5537).
///
/// Fails closed on DB error (matches [`virtual_non_remote_owns_name`]).
#[allow(clippy::result_large_err)]
pub(crate) async fn npm_virtual_owner_min_priority(
    db: &PgPool,
    virtual_repo_id: Uuid,
    non_remote_ids: &[Uuid],
    package_name: &str,
    version: &str,
) -> Result<Option<i32>, Response> {
    if non_remote_ids.is_empty() {
        return Ok(None);
    }

    // Which non-Remote members own this exact name@version, and at what
    // member priority? Joined against `virtual_repo_members` — the same
    // table `fetch_virtual_member_priorities` reads — so the ownership and
    // the priority the caller compares it against cannot drift apart.
    let owning: Vec<(Uuid, i32)> = sqlx::query_as(
        "SELECT DISTINCT a.repository_id, vrm.priority \
         FROM artifacts a \
         INNER JOIN virtual_repo_members vrm \
                 ON vrm.member_repo_id = a.repository_id \
                AND vrm.virtual_repo_id = $4 \
         WHERE a.repository_id = ANY($1) \
           AND a.is_deleted = false \
           AND LOWER(a.name) = LOWER($2) \
           AND a.version = $3",
    )
    .bind(non_remote_ids)
    .bind(package_name)
    .bind(version)
    .bind(virtual_repo_id)
    .fetch_all(db)
    .await
    .map_err(|e| shadowing_guard_db_err(virtual_repo_id, "npm", e))?;
    Ok(owning.iter().map(|(_, priority)| *priority).min())
}

/// [`virtual_non_remote_owns_name_exact_version`] over the non-Remote leaves
/// of an expansion the caller already holds ([`non_remote_leaf_ids`], #5537).
#[allow(clippy::result_large_err)]
pub(crate) async fn non_remote_ids_own_name_exact_version(
    db: &PgPool,
    virtual_repo_id: Uuid,
    non_remote_ids: &[Uuid],
    package_name: &str,
    version: &str,
    format: &str,
) -> Result<bool, Response> {
    if non_remote_ids.is_empty() {
        return Ok(false);
    }

    let exists = sqlx::query(
        "SELECT 1 FROM artifacts \
         WHERE repository_id = ANY($1) \
           AND is_deleted = false \
           AND LOWER(name) = LOWER($2) \
           AND version = $3 \
         LIMIT 1",
    )
    .bind(non_remote_ids)
    .bind(package_name)
    .bind(version)
    .fetch_optional(db)
    .await
    .map_err(|e| shadowing_guard_db_err(virtual_repo_id, format, e))?;
    Ok(exists.is_some())
}

/// Decide whether `requested` matches any of the locally-owned `stored`
/// versions for the shadowing guard.
///
/// Fail-safe: when `requested` cannot be confidently canonicalized (e.g. a
/// PEP 427 filename-escaped local segment that drops the `+`, yielding
/// `1.2.3_gitsha`), we cannot prove it differs from the locally-owned versions,
/// so we treat the name as owned (suppress the proxy) rather than allowing
/// fan-out. Allowing fan-out for a locally-owned name+version is the
/// dependency-confusion hole. When both sides canonicalize we compare by PEP 440
/// equality; an unparseable stored row falls back to exact case-insensitive
/// match.
pub(crate) fn pypi_version_owned(requested: &str, stored_versions: &[String]) -> bool {
    let Some(requested_canon) = PypiHandler::canonical_version(requested) else {
        return true;
    };

    stored_versions
        .iter()
        .any(|stored| match PypiHandler::canonical_version(stored) {
            Some(s) => requested_canon == s,
            None => stored.eq_ignore_ascii_case(requested),
        })
}

pub(crate) fn shadowing_guard_db_err(
    virtual_repo_id: Uuid,
    format: &str,
    e: sqlx::Error,
) -> Response {
    let text = e.to_string();
    // Pool saturation is transient capacity, not a guard failure: shed to 503 +
    // Retry-After so clients back off, instead of failing closed to 500 (#1437).
    // Real query failures still fail closed to a non-leaking 500 below.
    if crate::error::is_pool_timeout(&text) {
        return map_db_err(text);
    }
    tracing::error!(
        event = "shadowing_guard_db_error",
        virtual_repo_id = %virtual_repo_id,
        format = format,
        error = %text,
        "shadowing-guard DB query failed; failing closed to 500",
    );
    (StatusCode::INTERNAL_SERVER_ERROR, "Database error").into_response()
}

/// `repository_config` key holding the JSON array of allowed npm scopes.
pub(crate) const NPM_ALLOWED_SCOPES_KEY: &str = "npm_allowed_scopes";

/// `repository_config` key holding the unscoped-package toggle ("true"/"false").
pub(crate) const NPM_ALLOW_UNSCOPED_KEY: &str = "npm_allow_unscoped";

/// `repository_config` key holding the JSON array of allowed npm name globs
/// (#2424). Additive to `npm_allowed_scopes`: an unset key has no effect, so
/// repositories configured before #2424 behave byte-identically.
pub(crate) const NPM_ALLOWED_NAME_PATTERNS_KEY: &str = "npm_allowed_name_patterns";

/// Parsed shape of an npm package name for scope-policy evaluation.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum NpmNameShape<'a> {
    /// `@scope/name` — carries the `@scope` part (including the `@`).
    Scoped(&'a str),
    /// Plain `name` with no scope.
    Unscoped,
    /// Not a well-formed npm package name (e.g. `@scope` without a name,
    /// `@/x`, or an empty string).
    Invalid,
}

/// Split an npm package name into its scope-policy-relevant shape.
pub(crate) fn npm_name_shape(package_name: &str) -> NpmNameShape<'_> {
    if package_name.is_empty() {
        return NpmNameShape::Invalid;
    }
    let Some(rest) = package_name.strip_prefix('@') else {
        return NpmNameShape::Unscoped;
    };
    match rest.split_once('/') {
        Some((scope, name)) if !scope.is_empty() && !name.is_empty() && !name.contains('/') => {
            NpmNameShape::Scoped(&package_name[..scope.len() + 1])
        }
        _ => NpmNameShape::Invalid,
    }
}

/// Per-repository npm name-namespace policy (#2327).
///
/// Stored in `repository_config` (`npm_allowed_scopes` = JSON array,
/// `npm_allow_unscoped` = bool) for Remote repositories. Virtual candidate
/// selection consults the policy before proxying a package name to a Remote
/// member. A repository with no stored policy is unrestricted (default
/// behaviour unchanged).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct NpmScopePolicy {
    /// Allowed `@scope` values, case-folded to lowercase. Empty = no scope
    /// restriction.
    pub(crate) allowed_scopes: Vec<String>,
    /// Whether unscoped package names may be resolved through this
    /// repository. `None` = not configured; treated as "deny" once the
    /// policy is otherwise active (fail-closed) and "allow" otherwise.
    pub(crate) allow_unscoped: Option<bool>,
    /// Allowed full-package-name glob patterns (`*`/`?`), case-folded to
    /// lowercase (#2424). Additive to `allowed_scopes`: a name is allowed if
    /// its scope is in `allowed_scopes` OR any of these globs matches the full
    /// package name. Empty = no pattern restriction (default, unchanged).
    pub(crate) allowed_name_patterns: Vec<String>,
}

impl NpmScopePolicy {
    /// A policy participates in filtering iff an allow-list is present, a name
    /// pattern list is present (#2424), or unscoped resolution was explicitly
    /// switched off.
    pub(crate) fn is_active(&self) -> bool {
        !self.allowed_scopes.is_empty()
            || !self.allowed_name_patterns.is_empty()
            || self.allow_unscoped == Some(false)
    }

    /// Whether any configured name glob matches `package_name` (case-folded).
    fn pattern_matches(&self, package_name: &str) -> bool {
        if self.allowed_name_patterns.is_empty() {
            return false;
        }
        let name = package_name.to_ascii_lowercase();
        self.allowed_name_patterns
            .iter()
            .any(|pattern| crate::util::glob::glob_match(&pattern.to_ascii_lowercase(), &name))
    }

    /// Whether `package_name` may be resolved through the repository this
    /// policy belongs to. Inactive policies allow everything; active
    /// policies fail closed on malformed names.
    pub(crate) fn allows(&self, package_name: &str) -> bool {
        if !self.is_active() {
            return true;
        }
        match npm_name_shape(package_name) {
            NpmNameShape::Scoped(scope) => {
                // Preserve the #2327 semantics: when neither a scope allow-list
                // nor a name-pattern allow-list is configured (the policy is
                // active only because `allow_unscoped == Some(false)`), every
                // scoped name is still allowed. Otherwise a scoped name passes
                // iff its scope is allow-listed OR a name glob matches.
                (self.allowed_scopes.is_empty() && self.allowed_name_patterns.is_empty())
                    || self
                        .allowed_scopes
                        .iter()
                        .any(|allowed| allowed == &scope.to_ascii_lowercase())
                    || self.pattern_matches(package_name)
            }
            NpmNameShape::Unscoped => {
                self.allow_unscoped == Some(true) || self.pattern_matches(package_name)
            }
            NpmNameShape::Invalid => false,
        }
    }
}

/// Fail-closed error for an npm scope-policy value that is *present* in
/// `repository_config` but cannot be parsed (#2726). The admin write path only
/// ever stores serde-encoded JSON lists and literal `"true"`/`"false"`, so a
/// corrupt value is never a legitimate state — treating it as "unset" would
/// silently lift the operator's allowlist (same swallow class as #2672).
fn npm_policy_value_corrupt(
    repo_id: uuid::Uuid,
    key: &str,
    err: &dyn std::fmt::Display,
) -> AppError {
    tracing::error!(
        repo_id = %repo_id,
        key,
        error = %err,
        "npm scope policy value present but unparseable; failing closed (#2726)"
    );
    AppError::ServiceUnavailable("npm scope policy configuration is invalid".to_string())
}

/// Parse a stored JSON string-list policy value (scopes / name patterns),
/// case-folded. A present-but-corrupt value fails closed (#2726).
pub(crate) fn parse_npm_policy_list(
    repo_id: uuid::Uuid,
    key: &str,
    value: &str,
) -> Result<Vec<String>, AppError> {
    Ok(serde_json::from_str::<Vec<String>>(value)
        .map_err(|e| npm_policy_value_corrupt(repo_id, key, &e))?
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect())
}

/// Batch-load the npm scope policies for a set of member repositories in a
/// single query. Repositories with no stored policy are absent from the map
/// (treated as unrestricted). Mirrors the runtime-query style of
/// `fetch_pypi_upstream_index_path` (no compile-time sqlx macro) so offline
/// `cargo check` needs no prepared query data.
///
/// An *absent* policy row keeps meaning "unrestricted" — the legitimate
/// unconfigured state. An *error* — a database failure, or a stored value that
/// is present but cannot be parsed — must NOT be silently downgraded to that
/// unrestricted default (#2726, same class as #2672): both return
/// `Err(AppError::ServiceUnavailable)` (503) so the request fails CLOSED
/// instead of a DB blip or a corrupt row lifting the operator's allowlist.
pub(crate) async fn fetch_npm_scope_policies(
    db: &PgPool,
    repo_ids: &[uuid::Uuid],
) -> Result<std::collections::HashMap<uuid::Uuid, NpmScopePolicy>, AppError> {
    let mut policies: std::collections::HashMap<uuid::Uuid, NpmScopePolicy> =
        std::collections::HashMap::new();
    if repo_ids.is_empty() {
        return Ok(policies);
    }
    let rows: Vec<(uuid::Uuid, String, String)> = sqlx::query_as(
        "SELECT repository_id, key, value FROM repository_config \
         WHERE repository_id = ANY($1) AND key IN ($2, $3, $4)",
    )
    .bind(repo_ids)
    .bind(NPM_ALLOWED_SCOPES_KEY)
    .bind(NPM_ALLOW_UNSCOPED_KEY)
    .bind(NPM_ALLOWED_NAME_PATTERNS_KEY)
    .fetch_all(db)
    .await
    .map_err(|e| {
        // Fail CLOSED on a genuine DB error rather than treating it as
        // "no policy configured" (allow all) — see #2726.
        tracing::error!(
            error = %e,
            "failed to load npm scope policies; failing closed (#2726)"
        );
        AppError::ServiceUnavailable("npm scope policy temporarily unavailable".to_string())
    })?;

    for (repo_id, key, value) in rows {
        let policy = policies.entry(repo_id).or_default();
        if key == NPM_ALLOWED_SCOPES_KEY {
            policy.allowed_scopes = parse_npm_policy_list(repo_id, &key, &value)?;
        } else if key == NPM_ALLOW_UNSCOPED_KEY {
            // A present-but-corrupt boolean must not silently become "unset":
            // that would lift an explicit `false` (block-unscoped) — #2726.
            policy.allow_unscoped = Some(
                value
                    .parse::<bool>()
                    .map_err(|e| npm_policy_value_corrupt(repo_id, &key, &e))?,
            );
        } else if key == NPM_ALLOWED_NAME_PATTERNS_KEY {
            policy.allowed_name_patterns = parse_npm_policy_list(repo_id, &key, &value)?;
        }
    }
    Ok(policies)
}

/// `repository_config` key on an npm VIRTUAL repository holding the isolate
/// toggle (`"true"`/`"false"`, #3767).
///
/// Unset (the default) keeps the union semantics of #2844/#3743: every
/// member's versions are advertised and downloadable, with the per-version
/// shadowing guard (#3646/#3955) deciding which member serves a version two
/// members both hold. When set, a package NAME owned by any non-Remote member
/// of the virtual (any non-deleted artifact of that name, nested members
/// included) is served exclusively from those members: Remote members are
/// dropped from the packument merge AND refused on the tarball leg, so
/// resolution and download agree — PyPI's #1600 posture, opted into per
/// virtual. Names no hosted member owns still federate from upstream.
pub(crate) const NPM_VIRTUAL_ISOLATE_HOSTED_NAMES_KEY: &str = "npm_virtual_isolate_hosted_names";

/// Parse the stored isolate toggle. Absent means off (the legitimate
/// unconfigured state). A present-but-unparseable value is treated as ON: it
/// must never silently revert to union semantics (#2726's rule), and ON is the
/// restrictive reading, so this is as fail-safe as a 503 while keeping the
/// whole virtual — including names no hosted member owns — in service. The
/// value is only ever written as `"true"`/`"false"`, so corruption takes a
/// manual edit, which the next update through the API overwrites.
pub(crate) fn parse_npm_virtual_isolate(repo_id: uuid::Uuid, stored: Option<&str>) -> bool {
    match stored {
        None => false,
        Some(value) => value.parse::<bool>().unwrap_or_else(|e| {
            tracing::error!(
                repo_id = %repo_id,
                key = NPM_VIRTUAL_ISOLATE_HOSTED_NAMES_KEY,
                value,
                error = %e,
                "npm virtual isolate toggle present but unparseable; treating it as ON \
                 (fail-safe) until it is rewritten (#3767)"
            );
            true
        }),
    }
}

/// Load the isolate toggle of an npm virtual repository (#3767). A DB error
/// fails closed (503), as the scope-policy load does (#2726).
pub(crate) async fn fetch_npm_virtual_isolate(
    db: &PgPool,
    virtual_repo_id: uuid::Uuid,
) -> Result<bool, AppError> {
    let stored: Option<String> = sqlx::query_scalar(
        "SELECT value FROM repository_config WHERE repository_id = $1 AND key = $2",
    )
    .bind(virtual_repo_id)
    .bind(NPM_VIRTUAL_ISOLATE_HOSTED_NAMES_KEY)
    .fetch_optional(db)
    .await
    .map_err(|e| {
        tracing::error!(
            error = %e,
            virtual_repo_id = %virtual_repo_id,
            "failed to load npm virtual isolate mode; failing closed (#3767)"
        );
        AppError::ServiceUnavailable("npm virtual isolate mode temporarily unavailable".to_string())
    })?;
    Ok(parse_npm_virtual_isolate(
        virtual_repo_id,
        stored.as_deref(),
    ))
}

/// True when isolate mode is on for this virtual AND a non-Remote member owns
/// `package_name`, i.e. every Remote member must be withheld for this name on
/// both legs (#3767). The ownership query only runs when the toggle is on, so
/// a virtual without isolate mode pays one indexed config lookup.
/// `non_remote_ids` are the Virtual's non-Remote leaves
/// ([`non_remote_leaf_ids`]).
async fn npm_virtual_isolates_name(
    db: &PgPool,
    virtual_repo_id: uuid::Uuid,
    non_remote_ids: &[uuid::Uuid],
    package_name: &str,
) -> Result<bool, Response> {
    let isolate = fetch_npm_virtual_isolate(db, virtual_repo_id)
        .await
        .map_err(IntoResponse::into_response)?;
    if !isolate {
        return Ok(false);
    }
    non_remote_ids_own_name_version(
        db,
        virtual_repo_id,
        non_remote_ids,
        package_name,
        None,
        "npm",
    )
    .await
}

/// Whether a virtual-repo member may serve as a candidate for
/// `package_name`. Only Remote members are subject to the scope policy;
/// Local/Staging members (and members with no stored policy) are always
/// eligible. Pure so the loop wiring is unit-testable without network/DB.
pub(crate) fn npm_member_eligible(
    member_repo_type: &RepositoryType,
    policy: Option<&NpmScopePolicy>,
    package_name: &str,
) -> bool {
    if member_repo_type != &RepositoryType::Remote {
        return true;
    }
    match policy {
        Some(p) => p.allows(package_name),
        None => true,
    }
}

/// Outcome of the npm virtual shadowing-guard ownership check
/// (#1217 / #3646 / #3955) for the requested `name@version`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum NpmVirtualOwnership {
    /// No non-Remote member owns the coordinate: Remote members serve
    /// normally.
    NotOwned,
    /// A non-Remote member owns the NAME and every Remote member is
    /// suppressed: either the filename carried no parseable version for it,
    /// so the guard cannot prove which versions are owned (fail-safe, #3646),
    /// or the virtual is in isolate mode, where a hosted-owned name never
    /// resolves upstream (#3767).
    OwnedNameOnly,
    /// A non-Remote member owns this exact `name@version`; carries the
    /// smallest `virtual_repo_members.priority` among the owning members
    /// (lower value = higher priority). Suppression is then decided PER
    /// REMOTE MEMBER — see [`remote_member_outranked_by_owner`].
    OwnedAtPriority(i32),
}

/// [`resolve_npm_virtual_ownership`] over the non-Remote leaves of an
/// expansion the caller already holds, so the guard expands the Virtual once
/// (#5537).
pub(crate) async fn resolve_npm_virtual_ownership_among(
    db: &PgPool,
    virtual_repo_id: uuid::Uuid,
    non_remote_ids: &[uuid::Uuid],
    package_name: &str,
    filename: &str,
) -> Result<NpmVirtualOwnership, Response> {
    // #3767: isolate mode — a hosted-owned NAME withholds every Remote member
    // regardless of version or priority, matching the packument merge, which
    // drops Remote members for that name entirely. Checked BEFORE the
    // `is_valid_npm_name` short-circuit below: hosted publish accepts names
    // that check rejects (uppercase, e.g. `MyPackage`), and the packument leg
    // isolates them case-insensitively, so skipping here would let the
    // tarball leg serve upstream for a name the packument hides.
    if npm_virtual_isolates_name(db, virtual_repo_id, non_remote_ids, package_name).await? {
        return Ok(NpmVirtualOwnership::OwnedNameOnly);
    }
    if !crate::formats::npm::is_valid_npm_name(package_name) {
        return Ok(NpmVirtualOwnership::NotOwned);
    }
    let Some(version) = npm_version_from_tarball_filename(package_name, filename) else {
        // Fail-safe (#3646): no readable version, so fall back to the
        // name-only guard rather than fan out on a shape we cannot read.
        let owns_name = non_remote_ids_own_name_version(
            db,
            virtual_repo_id,
            non_remote_ids,
            package_name,
            None,
            "npm",
        )
        .await?;
        return Ok(if owns_name {
            NpmVirtualOwnership::OwnedNameOnly
        } else {
            NpmVirtualOwnership::NotOwned
        });
    };
    let owner_min_priority =
        npm_virtual_owner_min_priority(db, virtual_repo_id, non_remote_ids, package_name, &version)
            .await?;
    Ok(match owner_min_priority {
        Some(min_priority) => NpmVirtualOwnership::OwnedAtPriority(min_priority),
        None => NpmVirtualOwnership::NotOwned,
    })
}

/// The members of the Virtual `virtual_repo_id` that may serve the tarball
/// `filename` of `package_name`, in resolution order, and the shadowing
/// guard's ownership outcome: the per-member scope policy (#2424) and the
/// priority-aware half of the shadowing guard (#3955) applied to `members`.
/// Remote members may then serve only when
/// [`npm_virtual_remotes_allowed`] says so. Shared by the tarball route and
/// the MCP pin check (#5456), so the two decide which member serves a
/// coordinate by the same code.
///
/// Supply-chain shadowing guard (#1217 follow-up, ak-hv3s). When a
/// non-Remote member of this Virtual repo owns the npm package at the
/// requested version, Remote members it OUTRANKS are blocked from satisfying
/// the download. `package_name` is the npm-canonical name (eg. `@types/node`
/// or `lodash`); `artifacts.name` stores the same shape, so a direct
/// case-insensitive comparison is what the guard performs.
///
/// #3646: the guard is version-aware. The virtual packument merge (#2844)
/// advertises every member's versions, so a hosted member holding one fork
/// build of a name must suppress Remote members only for the version it
/// actually owns. The version comes from the invariant
/// `<basename>-<version>.tgz` filename; a filename that does not carry this
/// package's version keeps the name-only guard (fail-safe).
///
/// #3955: the guard is priority-aware. The merge keeps the FIRST —
/// highest-priority — member's entry per version (`merge_packument_into`),
/// so the tarball leg must serve that same member's bytes or the advertised
/// `dist.integrity` does not match. An owning non-Remote member therefore
/// suppresses only the Remote members it outranks; a Remote member ranked at
/// or above every owner still surfaces.
///
/// #2424: the per-member npm scope policy applies to the direct-tarball path
/// exactly as the metadata/packument loops apply it, so a client that knows
/// the exact tarball URL (a pinned lockfile) cannot stream an out-of-scope
/// `@scope/pkg` through a Remote member. Non-Remote members are always
/// eligible.
///
/// `leaves` is the Virtual's unfiltered leaf expansion, which the owner
/// guard and the member ranks are read from, and `members` the set that may
/// serve (the caller's view of `leaves`): the caller expands the Virtual once
/// for the whole decision (#5537).
#[allow(clippy::result_large_err)]
pub(crate) async fn npm_virtual_eligible_members(
    db: &PgPool,
    virtual_repo_id: uuid::Uuid,
    leaves: &[ExpandedMember],
    members: Vec<crate::models::repository::Repository>,
    package_name: &str,
    filename: &str,
) -> Result<
    (
        NpmVirtualOwnership,
        Vec<crate::models::repository::Repository>,
    ),
    Response,
> {
    let ownership = resolve_npm_virtual_ownership_among(
        db,
        virtual_repo_id,
        &non_remote_leaf_ids(leaves),
        package_name,
        filename,
    )
    .await?;
    let member_ids: Vec<uuid::Uuid> = members.iter().map(|m| m.id).collect();
    let scope_policies = fetch_npm_scope_policies(db, &member_ids)
        .await
        .map_err(IntoResponse::into_response)?;
    let members: Vec<_> = members
        .into_iter()
        .filter(|m| npm_member_eligible(&m.repo_type, scope_policies.get(&m.id), package_name))
        .collect();
    let members = match ownership {
        NpmVirtualOwnership::OwnedAtPriority(owner_min_priority) => {
            let member_priorities = virtual_member_ranks(leaves);
            members
                .into_iter()
                .filter(|m| {
                    m.repo_type != RepositoryType::Remote
                        || !remote_member_outranked_by_owner(
                            owner_min_priority,
                            member_priorities.get(&m.id).copied(),
                        )
                })
                .collect()
        }
        _ => members,
    };
    Ok((ownership, members))
}

/// Whether a Remote member of `members` (as
/// [`npm_virtual_eligible_members`] left them) may serve at all. `false` is
/// the load-bearing security primitive: the resolver gets no proxy service
/// and every Remote member is skipped.
pub(crate) fn npm_virtual_remotes_allowed(
    ownership: NpmVirtualOwnership,
    members: &[crate::models::repository::Repository],
) -> bool {
    match ownership {
        NpmVirtualOwnership::NotOwned => true,
        NpmVirtualOwnership::OwnedNameOnly => false,
        NpmVirtualOwnership::OwnedAtPriority(_) => members
            .iter()
            .any(|m| m.repo_type == RepositoryType::Remote),
    }
}

/// The npm shadowing-guard suppression rule (#3955), the #2311 PyPI rule
/// ported to npm: an owning non-Remote member suppresses a Remote member
/// only when it OUTRANKS it (strictly lower priority value). A Remote
/// member at equal or higher priority still surfaces — the operator
/// explicitly ranked the upstream at or above the local owner, and the
/// priority-aware packument merge (#2844) advertises that same winner's
/// `dist.integrity` for the version, so the two legs of the virtual agree
/// and npm's SRI check passes. A Remote member with no priority row fails
/// safe: treated as outranked (suppressed), the pre-#3955 posture.
pub(crate) fn remote_member_outranked_by_owner(
    owner_min_priority: i32,
    remote_priority: Option<i32>,
) -> bool {
    owner_min_priority < remote_priority.unwrap_or(i32::MAX)
}

/// The npm version a tarball filename encodes for `package_name`, per the
/// registry's invariant filename shape `{basename}-{version}.tgz` (#3003).
///
/// `basename` is the unscoped half of the name (`@acme/widget` → `widget`), so
/// this resolves scoped and unscoped packages identically. Returns `None` when
/// the filename does not have that shape for this package — which the serve
/// path treats as inconclusive rather than guessing, because the version is
/// half of the identity the CVE engine must grade.
pub(crate) fn npm_version_from_tarball_filename(
    package_name: &str,
    filename: &str,
) -> Option<String> {
    let basename = package_name.rsplit('/').next().unwrap_or(package_name);
    let stem = filename.strip_suffix(".tgz")?;
    let version = stem.strip_prefix(&format!("{basename}-"))?;
    (!version.is_empty()).then(|| version.to_string())
}
