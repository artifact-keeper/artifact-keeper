//! The members of a virtual repository, expanded through nested virtuals.

use axum::response::Response;
use sqlx::PgPool;
use uuid::Uuid;

use crate::error::map_db_err;
use crate::models::repository::{Repository, RepositoryType};

/// Edges of the membership subgraph reachable from a virtual repository root,
/// with the member's full `repositories` row attached.
///
/// `UNION` (not `UNION ALL`) de-duplicates by edge
/// `(virtual_repo_id, member_repo_id, priority)`, so the recursion stops the
/// moment no NEW edge appears: a cycle (`A -> B -> A`) contributes its edges
/// once and terminates in O(edges) with no depth parameter, and a diamond
/// (two virtuals sharing a member) expands the shared edge once. The
/// recursive term only follows edges whose SOURCE is itself a virtual
/// repository, matching the write-time invariant that only virtuals have
/// members; garbage rows keyed at a non-virtual parent never enter the walk.
///
/// Dynamic query API (not the `query!` macro) so this graph walk does not
/// depend on an updated offline SQLx cache — the convention the
/// cycle-detection and storage-aggregation walks already use.
const VIRTUAL_MEMBER_EDGES_SQL: &str = r#"
    WITH RECURSIVE reach AS (
        SELECT vrm.virtual_repo_id, vrm.member_repo_id, vrm.priority
          FROM virtual_repo_members vrm
         WHERE vrm.virtual_repo_id = $1
        UNION
        SELECT vrm.virtual_repo_id, vrm.member_repo_id, vrm.priority
          FROM reach
          JOIN repositories parent
            ON parent.id = reach.member_repo_id
           AND parent.repo_type = 'virtual'
          JOIN virtual_repo_members vrm
            ON vrm.virtual_repo_id = reach.member_repo_id
    )
    SELECT
        reach.virtual_repo_id AS parent_id,
        reach.priority AS member_priority,
        r.id, r.key, r.name, r.description,
        r.format, r.repo_type,
        r.storage_backend, r.storage_path, r.upstream_url,
        r.visibility, r.is_public, r.quota_bytes, r.promotion_only,
        r.replication_priority,
        r.curation_enabled, r.curation_source_repo_id, r.curation_target_repo_id,
        r.curation_default_action, r.curation_sync_interval_secs, r.curation_auto_fetch,
        r.age_gate_enabled, r.age_gate_min_age_days, r.versioning_enabled,
        r.project_id, r.created_at, r.updated_at
      FROM reach
      JOIN repositories r ON r.id = reach.member_repo_id
    "#;

/// One leaf of a recursive membership expansion: the repository plus the
/// chain of `virtual_repo_members.priority` values along the path the walk
/// FIRST reached it by, root's direct-member slot first. A leaf directly
/// under the root has a one-element path; a leaf inside a nested virtual at
/// the root's slot 2, sitting at the nested virtual's slot 1, has `[2, 1]`.
/// Equal-priority siblings share a path prefix element, so the path preserves
/// the "tie" a caller comparing priorities must see (#2311); the dense rank
/// [`virtual_member_ranks`] derives from it is what those callers consume.
#[derive(Debug)]
pub(crate) struct ExpandedMember {
    pub repo: Repository,
    pub priority_path: Vec<i32>,
    /// The nested virtual repositories on that same path, outermost first
    /// (the root itself excluded): empty for a direct member.
    pub via: Vec<Uuid>,
}

/// Result of recursively expanding a virtual repository's membership; see
/// [`fetch_virtual_members`] for the semantics. Carries the two guard flags
/// alongside the member list so the wrapper can log them and tests can assert
/// them directly.
#[derive(Debug)]
pub(crate) struct VirtualMemberExpansion {
    /// Leaf (non-virtual) members, de-duplicated, in DFS pre-order priority.
    pub members: Vec<ExpandedMember>,
    /// At least one membership edge was skipped because following it would
    /// have re-entered a repository already on the current path — the stored
    /// graph contains a cycle. Unreachable through the API (the write-time
    /// guard in `RepositoryService::add_virtual_member` refuses cycle-closing
    /// inserts), so a set flag signals direct table manipulation or a guard
    /// bug.
    pub cycle_edge_skipped: bool,
    /// At least one repository beyond `MAX_VIRTUAL_DEPTH` was not expanded
    /// (virtual) or not listed (leaf), so the result is truncated.
    pub depth_limit_reached: bool,
}

/// Recursive expansion behind [`fetch_virtual_members`].
///
/// The edge rows come from [`VIRTUAL_MEMBER_EDGES_SQL`]; the traversal itself
/// runs in Rust as an iterative depth-first pre-order walk:
///
/// * each virtual is EXPANDED at most once and each leaf EMITTED at most
///   once, so the walk is O(V + E) even on heavily shared (diamond) graphs;
///   because children are visited in priority order, the first visit to a
///   repository is always via the lexicographically smallest priority path,
///   which is exactly the rank the resolution callers expect;
/// * an edge whose target is already on the current path closes a CYCLE: it
///   is skipped and [`VirtualMemberExpansion::cycle_edge_skipped`] is set —
///   defence in depth behind the write-time guard, never a hang;
/// * repositories deeper than
///   [`MAX_VIRTUAL_DEPTH`](crate::services::repository_service::MAX_VIRTUAL_DEPTH)
///   — the same bound the write-time cycle guard enforces — are dropped and
///   [`VirtualMemberExpansion::depth_limit_reached`] is set.
pub(crate) async fn expand_virtual_members(
    db: &PgPool,
    virtual_repo_id: Uuid,
) -> Result<VirtualMemberExpansion, Response> {
    use sqlx::Row as _;

    let rows = sqlx::query(VIRTUAL_MEMBER_EDGES_SQL)
        .bind(virtual_repo_id)
        .fetch_all(db)
        .await
        // Route through map_db_err so pool saturation surfaces as 503 (capacity
        // shed) instead of 500, and to avoid leaking raw DB error text (#1437).
        .map_err(map_db_err)?;

    // Adjacency: parent virtual id -> its direct members in priority order
    // (ties broken by key so equal priorities still resolve deterministically).
    let mut children: std::collections::HashMap<Uuid, Vec<(i32, Repository)>> =
        std::collections::HashMap::new();
    for row in &rows {
        let parent_id: Uuid = row.try_get("parent_id").map_err(map_db_err)?;
        let priority: i32 = row.try_get("member_priority").map_err(map_db_err)?;
        let member: Repository = sqlx::FromRow::from_row(row).map_err(map_db_err)?;
        children
            .entry(parent_id)
            .or_default()
            .push((priority, member));
    }
    for members in children.values_mut() {
        members.sort_by(|(pa, a), (pb, b)| pa.cmp(pb).then_with(|| a.key.cmp(&b.key)));
    }

    // Everything goes through the stack — leaves as `Emit` events, virtuals
    // as `Enter` — pushed in reverse priority order so the LIFO pop visits
    // children highest-priority first. Emitting leaves inline while their
    // parent is processed would interleave them behind a higher-priority
    // sibling virtual's subtree. Each event carries the priority path from
    // the root to the node it names.
    enum Event {
        Enter(Uuid, usize, Vec<i32>, Vec<Uuid>),
        // Boxed: `Repository` is ~300 bytes against `Enter`'s 24, and the
        // enum would size every event to the largest variant.
        Emit(Box<ExpandedMember>),
        Exit(Uuid),
    }

    const MAX_DEPTH: usize = crate::services::repository_service::MAX_VIRTUAL_DEPTH;

    let mut members: Vec<ExpandedMember> = Vec::new();
    let mut expanded: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    let mut emitted: std::collections::HashSet<Uuid> = std::collections::HashSet::new();
    let mut on_path: std::collections::HashSet<Uuid> =
        std::collections::HashSet::from([virtual_repo_id]);
    let mut cycle_edge_skipped = false;
    let mut depth_limit_reached = false;
    let mut stack = vec![Event::Enter(virtual_repo_id, 0, Vec::new(), Vec::new())];

    while let Some(event) = stack.pop() {
        match event {
            Event::Exit(id) => {
                on_path.remove(&id);
            }
            Event::Emit(child) => {
                if emitted.insert(child.repo.id) {
                    members.push(*child);
                }
            }
            Event::Enter(id, depth, path, via) => {
                // The depth cap is applied BEFORE the node is marked expanded:
                // a virtual first reached too deep (down the long side of a
                // diamond) must still expand when a later, shallower path
                // reaches it, otherwise its leaves would vanish from the
                // listing even though they sit well within the cap.
                if depth > MAX_DEPTH {
                    depth_limit_reached = true;
                    continue;
                }
                if !expanded.insert(id) {
                    // Already expanded via an earlier (better-ranked) path.
                    continue;
                }
                on_path.insert(id);
                stack.push(Event::Exit(id));
                let Some(kids) = children.get(&id) else {
                    continue;
                };
                // The parent's whole ancestor chain (parent included) is on
                // `on_path` here — its Exit pops only after its subtree — so
                // an edge back onto the chain is exactly a cycle.
                for (priority, child) in kids.iter().rev() {
                    if on_path.contains(&child.id) {
                        cycle_edge_skipped = true;
                        continue;
                    }
                    let mut child_path = Vec::with_capacity(path.len() + 1);
                    child_path.extend_from_slice(&path);
                    child_path.push(*priority);
                    if child.repo_type == RepositoryType::Virtual {
                        let mut child_via = via.clone();
                        child_via.push(child.id);
                        stack.push(Event::Enter(child.id, depth + 1, child_path, child_via));
                    } else if depth + 1 > MAX_DEPTH {
                        depth_limit_reached = true;
                    } else {
                        stack.push(Event::Emit(Box::new(ExpandedMember {
                            repo: child.clone(),
                            priority_path: child_path,
                            via: via.clone(),
                        })));
                    }
                }
            }
        }
    }

    Ok(VirtualMemberExpansion {
        members,
        cycle_edge_skipped,
        depth_limit_reached,
    })
}

/// Fetch a virtual repository's content-owning members in resolution order
/// (#3840).
///
/// Membership is expanded RECURSIVELY: a member that is itself a virtual
/// repository contributes its own members, inlined at the slot the nested
/// virtual occupies in its parent's priority order (depth-first pre-order —
/// the ordering rule every resolution and listing caller shares, so "which
/// member wins a duplicate coordinate" is decided identically everywhere by
/// construction). Only LEAF repositories (local, remote, staging) are
/// returned: a virtual owns no artifacts, so the intermediate nodes could
/// never serve content and only confused the single-level walk into listing
/// nothing. A repository reachable through several paths (a diamond) appears
/// once, at its best (lexicographically smallest) priority rank.
///
/// Guards (the invariants the issue calls out):
///
/// * **Cycles terminate and are reported.** The write-time guard refuses
///   cycle-closing inserts, so a cycle can only arrive through direct table
///   manipulation; the read walk then skips the cycle-closing edge and logs a
///   warning rather than hanging or silently truncating.
/// * **Depth is capped** at `MAX_VIRTUAL_DEPTH` (32), the same bound the
///   write-time guard enforces; deeper members are omitted and a warning is
///   logged.
///
/// This helper applies NO access predicate: every caller must narrow the
/// result against the CALLER (see [`authorize_virtual_members`]) unless it is
/// an enforcement walk that deliberately needs the unfiltered set. Visibility
/// is decided by the LEAF's ACL alone — intermediate virtuals are transparent
/// grouping, the same convention `get_virtual_storage_usage` documents for
/// the storage aggregate.
pub async fn fetch_virtual_members(
    db: &PgPool,
    virtual_repo_id: Uuid,
) -> Result<Vec<Repository>, Response> {
    Ok(fetch_virtual_expansion(db, virtual_repo_id)
        .await?
        .members
        .into_iter()
        .map(|m| m.repo)
        .collect())
}

#[cfg(test)]
thread_local! {
    /// Calls of [`fetch_virtual_expansion`] on this thread: a test on a
    /// current-thread runtime counts how often one decision expands a
    /// Virtual (#5537).
    static VIRTUAL_EXPANSIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many times [`fetch_virtual_expansion`] ran on this thread.
#[cfg(test)]
pub(crate) fn virtual_expansion_count() -> usize {
    VIRTUAL_EXPANSIONS.with(|n| n.get())
}

/// [`expand_virtual_members`] plus the guard-flag logging every caller wants;
/// the shape behind [`fetch_virtual_members`] for callers that also need each
/// leaf's priority path ([`fetch_virtual_member_priorities`],
/// [`pypi_virtual_isolates_name`]).
pub(crate) async fn fetch_virtual_expansion(
    db: &PgPool,
    virtual_repo_id: Uuid,
) -> Result<VirtualMemberExpansion, Response> {
    #[cfg(test)]
    VIRTUAL_EXPANSIONS.with(|n| n.set(n.get() + 1));
    let expansion = expand_virtual_members(db, virtual_repo_id).await?;
    if expansion.cycle_edge_skipped {
        tracing::warn!(
            virtual_repo_id = %virtual_repo_id,
            "virtual repository membership graph contains a cycle; \
             cycle-closing edges were skipped during member expansion"
        );
    }
    if expansion.depth_limit_reached {
        tracing::warn!(
            virtual_repo_id = %virtual_repo_id,
            max_depth = crate::services::repository_service::MAX_VIRTUAL_DEPTH,
            "virtual repository nesting exceeds the maximum depth; deeper members were omitted"
        );
    }
    Ok(expansion)
}

/// The ids of the non-Remote leaves of an expansion, in resolution order:
/// the member set the shadowing guards look for an owner in.
pub(crate) fn non_remote_leaf_ids(members: &[ExpandedMember]) -> Vec<Uuid> {
    members
        .iter()
        .filter(|m| m.repo.repo_type != RepositoryType::Remote)
        .map(|m| m.repo.id)
        .collect()
}

/// Dense resolution rank of every leaf in an expansion, keyed by repository
/// id: `1` for the best-ranked leaf, increasing in resolution order, with
/// leaves that share a priority path (equal-priority siblings under the same
/// parent) sharing a rank. Lower means higher priority, exactly as
/// `virtual_repo_members.priority` reads for a flat virtual — and for a flat
/// virtual whose priorities run 1, 2, 3… the rank IS the priority. Nested
/// leaves take ranks between their parent virtual's neighbours, so a caller
/// comparing "does the owning local outrank this remote" (#2311) gets an
/// answer consistent with the order the resolver actually walks.
pub(crate) fn virtual_member_ranks(
    members: &[ExpandedMember],
) -> std::collections::HashMap<Uuid, i32> {
    let mut rank_of_path: std::collections::HashMap<&[i32], i32> = std::collections::HashMap::new();
    let mut ranks = std::collections::HashMap::with_capacity(members.len());
    for m in members {
        let next = rank_of_path.len() as i32 + 1;
        let rank = *rank_of_path
            .entry(m.priority_path.as_slice())
            .or_insert(next);
        ranks.insert(m.repo.id, rank);
    }
    ranks
}

/// Ids of a virtual repository's leaf members in the same resolution order
/// [`fetch_virtual_members`] returns, for callers that only need the id set
/// (package-catalog listing filters, ownership probes).
#[allow(clippy::result_large_err)]
pub async fn fetch_virtual_member_leaf_ids(
    db: &PgPool,
    virtual_repo_id: Uuid,
) -> Result<Vec<Uuid>, Response> {
    // UNFILTERED-ENFORCEMENT: the id form of the same raw walk; its callers
    // narrow or use it for ownership checks.
    Ok(fetch_virtual_members(db, virtual_repo_id)
        .await?
        .into_iter()
        .map(|m| m.id)
        .collect())
}
