//! Access decisions: who may read a repository, and who may change what.
//!
//! Two rules run through this module, and the proofs at the bottom state
//! them:
//!
//! * **token scope binds ahead of admin** (#3901, GHSA-8jr5-m466-gr96): a
//!   credential restricted to some repositories gets nothing outside them
//!   that an anonymous caller would not get, administrator or not.
//!   [`should_allow_repo_access`], [`build_mutation_allowed`] and
//!   [`member_mutation_admin_allowed`] do not take the restriction: their
//!   callers apply it;
//! * **a credential is never worse than none** (#2329, #3704): a public
//!   repository, which an anonymous caller may read, every caller may read.

/// A repository's visibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub enum Visibility {
    /// Readable by anyone, including unauthenticated callers.
    Public,
    /// Readable by any resolved principal; never by an anonymous caller.
    Internal,
    /// Readable only by principals holding a grant.
    Private,
}

impl Visibility {
    /// Whether an unauthenticated caller may read the repository.
    pub fn allows_anonymous_read(self) -> bool {
        match self {
            Self::Public => true,
            Self::Internal | Self::Private => false,
        }
    }

    /// Whether a caller whose credentials resolved to some principal may read
    /// the repository without holding any grant on it.
    pub fn allows_authenticated_read(self) -> bool {
        match self {
            Self::Public | Self::Internal => true,
            Self::Private => false,
        }
    }
}

/// What a repository's visibility and the caller's credential decide about a
/// read, before any grant lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadBaseline {
    /// Readable.
    Allow,
    /// Refused with the existence-hiding 404.
    Hidden,
    /// Readable when the caller holds a grant carrying `read`.
    IfGranted,
    /// Readable when an anonymous read rule (#1849) admits the request.
    IfAnonymousRule,
}

/// The facts about an authenticated caller that [`read_baseline`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(kani, derive(kani::Arbitrary))]
pub struct ReadCaller {
    /// The credential's scopes allow this read. Sessions always do.
    pub reads: bool,
    /// The repository is inside the token's repository restriction.
    pub in_scope: bool,
    /// Global administrator.
    pub is_admin: bool,
}

/// The repository read decision, without the lookups.
///
/// `public OR (reads AND in_scope AND (internal OR is_admin OR grants))`,
/// and a caller that may not read is the anonymous caller, whose only way
/// past a non-public repository is an anonymous read rule.
pub fn read_baseline(caller: Option<ReadCaller>, visibility: Visibility) -> ReadBaseline {
    if visibility.allows_anonymous_read() {
        return ReadBaseline::Allow;
    }
    let Some(caller) = caller else {
        return ReadBaseline::IfAnonymousRule;
    };
    if !caller.reads {
        // A credential whose scopes do not allow the read is the anonymous
        // caller.
        return ReadBaseline::IfAnonymousRule;
    }
    // The repository restriction sits before the `internal` arm: an anonymous
    // caller is refused an internal repository outright, so a restricted
    // token has no credential-free baseline to have fallen below.
    if !caller.in_scope {
        ReadBaseline::Hidden
    } else if visibility.allows_authenticated_read() || caller.is_admin {
        ReadBaseline::Allow
    } else {
        ReadBaseline::IfGranted
    }
}

/// The tree-browse read decision. The same rule as [`read_baseline`] with
/// the grant lookup already answered and no anonymous read rules; the proof
/// `tree_read_agrees_with_the_repository_read` holds the two together.
pub fn tree_access_allowed(
    is_admin: bool,
    visibility: Visibility,
    is_authed: bool,
    token_allows: bool,
    has_role_grant: bool,
) -> bool {
    if visibility.allows_anonymous_read() {
        return true;
    }
    if !token_allows {
        return false;
    }
    if is_admin {
        return true;
    }
    if is_authed && visibility.allows_authenticated_read() {
        return true;
    }
    is_authed && has_role_grant
}

/// The coarse visibility gate: a repository anyone may read anonymously, or
/// any repository with an authenticated caller.
pub fn should_allow_repo_access(visibility: Visibility, has_auth: bool) -> bool {
    visibility.allows_anonymous_read() || has_auth
}

/// Tenant-ownership decision for the manual curation sync and curated
/// versions. The token's repository restriction binds first, public
/// repository and admin included: this is a mutation, so a public repository
/// is no baseline (GHSA-8jr5-m466-gr96).
pub fn sync_tenant_access_allowed(
    token_allows: bool,
    repo_is_public: bool,
    has_repo_grant: bool,
) -> bool {
    token_allows && (repo_is_public || has_repo_grant)
}

/// Whether a credential acts as an administrator: its owner is an admin
/// user, its scope ceiling grants `admin` (an interactive login has no
/// ceiling and does), and it is not restricted to some repositories
/// (GHSA-vvc3, #3901, GHSA-8jr5-m466-gr96). Every later `is_admin` read is
/// this answer.
pub fn effective_admin(
    owner_is_admin: bool,
    scope_grants_admin: bool,
    restricted_to_repos: bool,
) -> bool {
    owner_is_admin && scope_grants_admin && !restricted_to_repos
}

/// Which repositories a principal may list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListVisibility {
    /// What an anonymous caller lists.
    PublicOnly,
    /// The credential's allowed set, which the caller must still narrow to
    /// what its owner may list.
    TokenSet,
    /// Every repository.
    All,
    /// Public repositories plus the caller's own grants.
    OwnGrants,
}

/// The listing a principal gets. No credential that reads repositories
/// lists like an anonymous caller (GHSA-cq62-w9h8-9q63); a repository
/// restriction is checked before admin (#3901); then a global admin lists
/// everything and anyone else their own grants.
pub fn list_visibility(
    has_reading_credential: bool,
    restricted_to_repos: bool,
    is_admin: bool,
) -> ListVisibility {
    if !has_reading_credential {
        ListVisibility::PublicOnly
    } else if restricted_to_repos {
        ListVisibility::TokenSet
    } else if is_admin {
        ListVisibility::All
    } else {
        ListVisibility::OwnGrants
    }
}

/// Project administration (#2473): the credential must not be restricted to
/// a repository allowlist; within that, a global admin passes and anyone
/// else needs an `admin` grant on the project.
pub fn project_admin_allowed(
    token_is_unrestricted: bool,
    is_admin: bool,
    has_project_admin_grant: bool,
) -> bool {
    token_is_unrestricted && (is_admin || has_project_admin_grant)
}

/// The gate for instance-wide listings and settings: an administrator whose
/// credential is not restricted to a repository allowlist (#3901, #4273).
pub fn unscoped_admin_allowed(is_admin: bool, token_is_unrestricted: bool) -> bool {
    is_admin && token_is_unrestricted
}

/// A build changes only by an administrator or its creator.
pub fn build_mutation_allowed(is_admin: bool, caller_is_owner: bool) -> bool {
    is_admin || caller_is_owner
}

/// Virtual-member mutations: an administrator, or a holder of the
/// `repository:admin` action on the virtual parent.
pub fn member_mutation_admin_allowed(is_admin: bool, has_repo_admin: bool) -> bool {
    is_admin || has_repo_admin
}

#[cfg(kani)]
mod proofs {
    use super::*;

    /// A repository-restricted credential is never an effective admin, nor
    /// is one whose scope ceiling lacks `admin` or whose owner is not an
    /// admin; an interactive admin login is. An effective admin passes every
    /// other admin gate in this module.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_restricted_credential_is_never_an_effective_admin() {
        let owner_is_admin: bool = kani::any();
        let scope_grants_admin: bool = kani::any();
        let restricted: bool = kani::any();
        let admin = effective_admin(owner_is_admin, scope_grants_admin, restricted);
        if restricted || !scope_grants_admin || !owner_is_admin {
            assert!(!admin);
        } else {
            assert!(admin);
        }
        if admin {
            assert!(unscoped_admin_allowed(admin, !restricted));
            assert!(project_admin_allowed(!restricted, admin, false));
            assert!(build_mutation_allowed(admin, false));
            assert!(member_mutation_admin_allowed(admin, false));
        }
        kani::cover!(admin);
        kani::cover!(owner_is_admin && scope_grants_admin && !admin);
        kani::cover!(owner_is_admin && !restricted && !admin);
    }

    /// The listing: everything only for an effective admin; a restricted
    /// credential gets `TokenSet` whoever owns it; no reading credential
    /// lists what an anonymous caller lists.
    #[kani::proof]
    #[kani::unwind(1)]
    fn only_an_effective_admin_lists_everything() {
        let reads: bool = kani::any();
        let owner_is_admin: bool = kani::any();
        let scope_grants_admin: bool = kani::any();
        let restricted: bool = kani::any();
        let admin = effective_admin(owner_is_admin, scope_grants_admin, restricted);
        let listing = list_visibility(reads, restricted, admin);
        assert_eq!(
            listing == ListVisibility::All,
            reads && owner_is_admin && scope_grants_admin && !restricted
        );
        if !reads {
            assert_eq!(listing, ListVisibility::PublicOnly);
        } else if restricted {
            assert_eq!(listing, ListVisibility::TokenSet);
        }
        // The same with any stored admin flag: a restriction is read first.
        let raw_admin: bool = kani::any();
        if restricted {
            assert!(list_visibility(reads, restricted, raw_admin) != ListVisibility::All);
        }
        kani::cover!(listing == ListVisibility::All);
        kani::cover!(listing == ListVisibility::OwnGrants && owner_is_admin);
        kani::cover!(listing == ListVisibility::TokenSet && owner_is_admin);
    }

    /// Whether the read goes through, given the answers to the two lookups
    /// [`read_baseline`] defers.
    fn reads(baseline: ReadBaseline, has_grant: bool, anonymous_rule_admits: bool) -> bool {
        match baseline {
            ReadBaseline::Allow => true,
            ReadBaseline::Hidden => false,
            ReadBaseline::IfGranted => has_grant,
            ReadBaseline::IfAnonymousRule => anonymous_rule_admits,
        }
    }

    /// Token scope binds ahead of admin, on a read: outside its repository
    /// restriction a credential that may read gets a non-public repository
    /// hidden, administrator and grant holder included.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_restricted_token_reads_nothing_out_of_scope() {
        let mut caller: ReadCaller = kani::any();
        caller.reads = true;
        caller.in_scope = false;
        let visibility: Visibility = kani::any();
        let baseline = read_baseline(Some(caller), visibility);
        if visibility != Visibility::Public {
            assert_eq!(baseline, ReadBaseline::Hidden);
        }
        let has_grant: bool = kani::any();
        let is_authed: bool = kani::any();
        assert_eq!(
            tree_access_allowed(caller.is_admin, visibility, is_authed, false, has_grant),
            visibility == Visibility::Public
        );
        kani::cover!(caller.is_admin && visibility == Visibility::Private);
        kani::cover!(visibility == Visibility::Internal && has_grant);
    }

    /// A credential is never worse than none on visibility: a public
    /// repository is readable by every caller, whatever its scopes,
    /// restriction or role, and a credential whose scopes do not allow the
    /// read gets exactly what the anonymous caller gets.
    ///
    /// This is deliberately not claimed for anonymous read rules (#1849): a
    /// principal that may read is asked for a grant and is not offered the
    /// rule, so on a non-public repository with such a rule it can be
    /// refused where the anonymous caller is admitted. The last cover shows
    /// that case exists.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_credential_is_never_worse_than_none() {
        let caller: ReadCaller = kani::any();
        let visibility: Visibility = kani::any();
        let has_grant: bool = kani::any();
        let rule: bool = kani::any();
        let anonymous = reads(read_baseline(None, visibility), false, rule);
        let with_credential = reads(read_baseline(Some(caller), visibility), has_grant, rule);
        if visibility == Visibility::Public {
            assert!(with_credential && anonymous);
        }
        if !caller.reads {
            assert_eq!(with_credential, anonymous);
        }
        kani::cover!(!caller.reads && visibility == Visibility::Public);
        kani::cover!(!caller.reads && anonymous && visibility == Visibility::Private);
        kani::cover!(
            anonymous && !with_credential && caller.reads && caller.in_scope,
            "a reading principal is not offered the anonymous rule"
        );
    }

    /// The whole read rule, both directions:
    /// `public OR (reads AND in_scope AND (internal OR is_admin OR grants))`,
    /// with the anonymous read rule the only other way in, and only for a
    /// caller that may not read.
    #[kani::proof]
    #[kani::unwind(1)]
    fn the_read_rule_is_exact() {
        let caller: Option<ReadCaller> = kani::any();
        let visibility: Visibility = kani::any();
        let has_grant: bool = kani::any();
        let rule: bool = kani::any();
        let got = reads(read_baseline(caller, visibility), has_grant, rule);
        let principal = caller.is_some_and(|c| c.reads);
        let by_credential = caller.is_some_and(|c| {
            c.reads && c.in_scope && (visibility == Visibility::Internal || c.is_admin || has_grant)
        });
        let expected = visibility == Visibility::Public || by_credential || (!principal && rule);
        assert_eq!(got, expected);
        kani::cover!(by_credential && visibility == Visibility::Private);
        kani::cover!(!principal && rule && visibility == Visibility::Internal);
        kani::cover!(!got);
    }

    /// An anonymous caller never reads an internal or private repository on
    /// visibility alone, and neither does a credential that may not read.
    #[kani::proof]
    #[kani::unwind(1)]
    fn internal_is_never_anonymous() {
        let mut caller: ReadCaller = kani::any();
        caller.reads = false;
        let visibility: Visibility = kani::any();
        // The hypothesis: the repository is not public.
        kani::assume(visibility != Visibility::Public);
        assert_eq!(
            read_baseline(None, visibility),
            ReadBaseline::IfAnonymousRule
        );
        assert_eq!(
            read_baseline(Some(caller), visibility),
            ReadBaseline::IfAnonymousRule
        );
        assert!(!should_allow_repo_access(visibility, false));
        assert!(!tree_access_allowed(
            false,
            visibility,
            false,
            true,
            kani::any()
        ));
        kani::cover!(visibility == Visibility::Internal && caller.is_admin);
    }

    /// The tree browser and the repository read gate are the same rule: for
    /// a caller that may read (or no caller), with no anonymous read rule in
    /// play, they give the same answer on every input.
    #[kani::proof]
    #[kani::unwind(1)]
    fn tree_read_agrees_with_the_repository_read() {
        let is_admin: bool = kani::any();
        let visibility: Visibility = kani::any();
        let is_authed: bool = kani::any();
        let in_scope: bool = kani::any();
        let has_grant: bool = kani::any();
        // An anonymous caller carries no restriction and is no administrator.
        kani::assume(is_authed || (in_scope && !is_admin));
        let caller = if is_authed {
            Some(ReadCaller {
                reads: true,
                in_scope,
                is_admin,
            })
        } else {
            None
        };
        let repository = reads(read_baseline(caller, visibility), has_grant, false);
        let tree = tree_access_allowed(is_admin, visibility, is_authed, in_scope, has_grant);
        assert_eq!(tree, repository);
        kani::cover!(tree && visibility == Visibility::Private && !is_admin);
        kani::cover!(!tree && is_authed && is_admin);
        kani::cover!(!is_authed && visibility == Visibility::Internal);
    }

    /// Token scope binds ahead of admin, on mutations and administration: a
    /// credential restricted away from the target is refused by the sync
    /// gate, the project gate and the instance-wide gate, whatever else it
    /// holds.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_restricted_token_administers_nothing_out_of_scope() {
        let is_admin: bool = kani::any();
        let public: bool = kani::any();
        let grant: bool = kani::any();
        assert!(!sync_tenant_access_allowed(false, public, grant));
        assert!(!project_admin_allowed(false, is_admin, grant));
        assert!(!unscoped_admin_allowed(is_admin, false));
        kani::cover!(is_admin && public && grant, "holds everything else");
    }

    /// The mutation gates, exactly.
    #[kani::proof]
    #[kani::unwind(1)]
    fn the_mutation_gates_are_exact() {
        let a: bool = kani::any();
        let b: bool = kani::any();
        let c: bool = kani::any();
        // Sync: in scope, and the repository is public or the caller holds a
        // grant; being an administrator is not an input at all.
        assert_eq!(sync_tenant_access_allowed(a, b, c), a && (b || c));
        // Project administration: unrestricted, and admin or project admin.
        assert_eq!(project_admin_allowed(a, b, c), a && (b || c));
        // Instance-wide: both, never one.
        assert_eq!(unscoped_admin_allowed(a, b), a && b);
        // Builds and virtual members: either.
        assert_eq!(build_mutation_allowed(a, b), a || b);
        assert_eq!(member_mutation_admin_allowed(a, b), a || b);
        kani::cover!(a && !b && !c);
        kani::cover!(!a && b && c);
    }

    /// The coarse gate turns away exactly the anonymous caller on a
    /// repository that is not public, and `internal` answers as `private`.
    #[kani::proof]
    #[kani::unwind(1)]
    fn the_coarse_gate_refuses_only_anonymous_on_non_public() {
        let visibility: Visibility = kani::any();
        let has_auth: bool = kani::any();
        assert_eq!(
            should_allow_repo_access(visibility, has_auth),
            has_auth || visibility == Visibility::Public
        );
        assert_eq!(
            should_allow_repo_access(Visibility::Internal, has_auth),
            should_allow_repo_access(Visibility::Private, has_auth)
        );
        kani::cover!(!has_auth && visibility == Visibility::Internal);
    }
}
