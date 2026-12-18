import ArtifactKeeper.Auth.MintRepoCeiling

/-!
# Repository read gates: search, tree browser, and `require_visible`

A model of three gates that answer "may this caller read this repository":

* `classify_repo_access`, `intersect_token_scope`, `resolve_accessible_repos`
  and the visibility SQL in `resolve_visible_repos`
  (`backend/src/api/handlers/search.rs`);
* `tree_access_allowed` and the grant lookup in `authorize_tree_read`
  (`backend/src/api/handlers/tree.rs`);
* `require_visible` (`backend/src/api/handlers/repositories.rs`), the canonical
  `public OR (in_scope AND (internal OR is_admin OR grants))`, used here as the
  reference the other two should agree with.

`AccessScope::grants` is `Scope.grants` from `MintRepoCeiling`, reused.
`Principal.isAdmin` is the value after `with_scope_gated_admin`
(`backend/src/api/middleware/auth.rs`), so an admin-owned token is an admin
here only when its scopes carry `admin` or `*`.

The database is abstracted per repository by `Grants`: `roleAssignment` is the
action-blind `role_assignments` arm (repository row or global NULL row),
`permReadGrant` the `permissions_read_grant_join_for` arm, `readGrant` the
answer of `user_can_access_repo(.., RepoAccess::READ)`, `anonIpRead` the
answer of `anonymous_can_read_repo`. The `~deleting~` key filter is omitted.

The guarantee: a private repository is read only by a caller whose token
scope grants it and who is an admin or holds a grant on it, and the tree is
never more permissive than `require_visible`. It holds for all three
(`search_private_confined`, `tree_private_confined`,
`requireVisible_private_confined`, `tree_within_requireVisible`).

The tree's admin arm sits below the token-scope check (#3901: token scope
binds ahead of admin). It used to sit first, and a repository-scoped admin
token browsed and downloaded every private and internal repository
(GHSA-8jr5-m466-gr96); `tree_refuses_scoped_admin_outside_scope` is that
case, now refused. `search_admits_role_without_read` records the other
direction: an action-blind role assignment lists a private repository in
search while the tree and `require_visible` refuse it (acknowledged in
`resolve_visible_repos`).

Paired Rust tests: `test_access_admin_out_of_scope_denied_unless_public` and
`scoped_admin_token_cannot_browse_private_repo_outside_scope`
(`backend/src/api/handlers/tree.rs`).
-/

namespace ArtifactKeeper.Auth.RepoReadGates

open ArtifactKeeper.Auth.MintRepoCeiling (Repo Scope)

/-- `RepositoryVisibility`. -/
inductive Visibility where
  /-- `Public`. -/
  | pub
  | internal
  /-- `Private`. -/
  | priv
  deriving DecidableEq, Repr

/-- `RepositoryVisibility::allows_anonymous_read`. -/
def Visibility.allowsAnonymousRead : Visibility → Bool
  | .pub => true
  | _ => false

/-- `RepositoryVisibility::allows_authenticated_read`. -/
def Visibility.allowsAuthenticatedRead : Visibility → Bool
  | .pub => true
  | .internal => true
  | .priv => false

/-- `public_read_satisfies_acl`. -/
def publicReadSatisfiesAcl (v : Visibility) (action : String) : Bool :=
  v.allowsAnonymousRead && action == "read"

/-- `authenticated_read_satisfies_acl`. -/
def authenticatedReadSatisfiesAcl (v : Visibility) (action : String) : Bool :=
  v.allowsAuthenticatedRead && action == "read"

/-- `TREE_READ_ACTION`. -/
def treeReadAction : String := "read"

/-- `AccessScope::grants` as a `Bool` (the Rust returns `bool`). -/
def grantsB : Scope → Repo → Bool
  | .unrestricted, _ => true
  | .restricted ids, r => decide (r ∈ ids)

theorem grantsB_iff (s : Scope) (r : Repo) : grantsB s r = true ↔ s.grants r := by
  cases s <;> simp [grantsB, Scope.grants]

/-- `with_scope_gated_admin`: an effective admin is owned by an admin user,
carries the `admin` scope, and is not restricted to repositories. -/
def scopeGatedAdmin (ownerIsAdmin hasAdminScope : Bool) (s : Scope) : Bool :=
  ownerIsAdmin && hasAdminScope && decide (s = .unrestricted)

/-- A repository-restricted credential is never an effective admin
(GHSA-8jr5-m466-gr96). The gates below are proved for any principal, so they
hold even without this. -/
theorem scopeGatedAdmin_unrestricted (o h : Bool) (s : Scope)
    (hadm : scopeGatedAdmin o h s = true) : s = .unrestricted := by
  cases o <;> cases h <;> simp_all [scopeGatedAdmin]

/-- The fields of `AuthExtension` these gates read. -/
structure Principal where
  userId : Nat
  /-- After `with_scope_gated_admin`. -/
  isAdmin : Bool
  /-- `allowed_repo_ids`. -/
  scope : Scope
  deriving DecidableEq, Repr

/-- What the database answers for one principal and one repository. -/
structure Grants where
  roleAssignment : Bool
  permReadGrant : Bool
  readGrant : Bool
  anonIpRead : Bool
  deriving DecidableEq, Repr

/-! ## Search -/

/-- `RepoAccessMode`. -/
inductive RepoAccessMode where
  | all
  | userScoped (userId : Nat)
  | publicOnly
  deriving DecidableEq, Repr

/-- `classify_repo_access`. -/
def classifyRepoAccess : Option Principal → RepoAccessMode
  | some a => if a.isAdmin then .all else .userScoped a.userId
  | none => .publicOnly

/-- `resolve_visible_repos`, over the repositories `repos` with visibility
`vis` and grants `g`. `.unrestricted` is the Rust `None` (no filter). -/
def resolveVisibleRepos (auth : Option Principal) (repos : List Repo)
    (vis : Repo → Visibility) (g : Repo → Grants) : Scope :=
  match classifyRepoAccess auth with
  | .all => .unrestricted
  | .userScoped _ =>
    .restricted (repos.filter fun r =>
      vis r != .priv || (g r).roleAssignment || (g r).permReadGrant)
  | .publicOnly => .restricted (repos.filter fun r => vis r == .pub)

/-- `intersect_token_scope`. -/
def intersectTokenScope (visible token : Scope) : Scope :=
  match token with
  | .unrestricted => visible
  | .restricted scope =>
    match visible with
    | .unrestricted => .restricted scope
    | .restricted ids => .restricted (ids.filter fun id => decide (id ∈ scope))

/-- `resolve_accessible_repos`: an anonymous caller's token scope is `Admin`. -/
def resolveAccessibleRepos (auth : Option Principal) (repos : List Repo)
    (vis : Repo → Visibility) (g : Repo → Grants) : Scope :=
  intersectTokenScope (resolveVisibleRepos auth repos vis g)
    ((auth.map Principal.scope).getD .unrestricted)

/-- Search returns hits from `r`. -/
def searchAdmits (auth : Option Principal) (repos : List Repo)
    (vis : Repo → Visibility) (g : Repo → Grants) (r : Repo) : Bool :=
  grantsB (resolveAccessibleRepos auth repos vis g) r

theorem intersect_grants (v t : Scope) (r : Repo) :
    grantsB (intersectTokenScope v t) r = (grantsB v r && grantsB t r) := by
  cases t <;> cases v <;> simp [intersectTokenScope, grantsB]

/-- Search never shows a private repository to anyone but a caller whose token
scope grants it and who is an admin or holds a grant on it. -/
theorem search_private_confined (auth : Option Principal) (repos : List Repo)
    (vis : Repo → Visibility) (g : Repo → Grants) (r : Repo)
    (hpriv : vis r = .priv) (h : searchAdmits auth repos vis g r = true) :
    ∃ a, auth = some a ∧ a.scope.grants r ∧
      (a.isAdmin = true ∨ (g r).roleAssignment = true ∨ (g r).permReadGrant = true) := by
  unfold searchAdmits resolveAccessibleRepos at h
  rw [intersect_grants] at h
  cases auth with
  | none =>
    simp [resolveVisibleRepos, classifyRepoAccess, grantsB, hpriv] at h
  | some a =>
    refine ⟨a, rfl, ?_, ?_⟩
    · simp at h
      exact (grantsB_iff _ _).mp h.2
    · cases hadm : a.isAdmin
      · simp [resolveVisibleRepos, classifyRepoAccess, hadm, grantsB, hpriv] at h
        right
        cases hra : (g r).roleAssignment
        · simp [hra] at h; exact Or.inr h.1.2
        · exact Or.inl rfl
      · exact Or.inl rfl

/-! ## Tree browser -/

/-- `tree_access_allowed`: the public arm, then the token scope, then admin. -/
def treeAccessAllowed (isAdmin : Bool) (v : Visibility) (isAuthed tokenAllows hasRoleGrant : Bool) :
    Bool :=
  if publicReadSatisfiesAcl v treeReadAction then true
  else if !tokenAllows then false
  else if isAdmin then true
  else if isAuthed && authenticatedReadSatisfiesAcl v treeReadAction then true
  else isAuthed && hasRoleGrant

/-- `authorize_tree_read`: derives the inputs and calls `tree_access_allowed`. -/
def authorizeTreeRead (auth : Option Principal) (v : Visibility) (r : Repo) (g : Grants) : Bool :=
  let isAdmin := (auth.map Principal.isAdmin).getD false
  let isAuthed := auth.isSome
  let tokenAllows := (auth.map fun a => grantsB a.scope r).getD true
  let hasRoleGrant :=
    if !isAdmin && !v.allowsAuthenticatedRead && isAuthed && tokenAllows then
      match auth with
      | some _ => g.readGrant
      | none => false
    else false
  treeAccessAllowed isAdmin v isAuthed tokenAllows hasRoleGrant

/-- A private repository is tree-browsed only by a caller whose token scope
grants it and who is an admin or holds a `read` grant. -/
theorem tree_private_confined (auth : Option Principal) (r : Repo) (g : Grants)
    (h : authorizeTreeRead auth .priv r g = true) :
    ∃ a, auth = some a ∧ a.scope.grants r ∧ (a.isAdmin = true ∨ g.readGrant = true) := by
  cases auth with
  | none =>
    simp [authorizeTreeRead, treeAccessAllowed, publicReadSatisfiesAcl,
      Visibility.allowsAnonymousRead] at h
  | some a =>
    refine ⟨a, rfl, ?_⟩
    cases hg : grantsB a.scope r
    · simp [authorizeTreeRead, treeAccessAllowed, hg, publicReadSatisfiesAcl,
        Visibility.allowsAnonymousRead] at h
    · refine ⟨(grantsB_iff _ _).mp hg, ?_⟩
      cases hadm : a.isAdmin
      · simp [authorizeTreeRead, treeAccessAllowed, hadm, hg, publicReadSatisfiesAcl,
          authenticatedReadSatisfiesAcl, Visibility.allowsAnonymousRead,
          Visibility.allowsAuthenticatedRead] at h
        exact Or.inr h
      · exact Or.inl rfl

/-! ## The reference: `require_visible` -/

/-- `require_visible` (`true` is `Ok(())`). -/
def requireVisible (auth : Option Principal) (v : Visibility) (r : Repo) (g : Grants) : Bool :=
  if v.allowsAnonymousRead then true
  else
    match auth with
    | some a =>
      if !grantsB a.scope r then false
      else if v.allowsAuthenticatedRead then true
      else a.isAdmin || g.readGrant
    | none => g.anonIpRead

/-- `require_visible` confines a private repository to the token scope, admin
or not. -/
theorem requireVisible_private_confined (a : Principal) (r : Repo) (g : Grants)
    (h : requireVisible (some a) .priv r g = true) :
    a.scope.grants r ∧ (a.isAdmin = true ∨ g.readGrant = true) := by
  cases hg : grantsB a.scope r
  · simp [requireVisible, Visibility.allowsAnonymousRead, hg] at h
  · simp [requireVisible, Visibility.allowsAnonymousRead, Visibility.allowsAuthenticatedRead,
      hg] at h
    exact ⟨(grantsB_iff _ _).mp hg, h⟩

/-! ## Where the gates agree, and where they do not -/

/-- An admin user's API token carrying the `admin` scope and restricted to
repository 1 (`allowed_repo_ids = Restricted([1])`) with `is_admin` still set.
After the fix `with_scope_gated_admin` clears `is_admin` for every restricted
credential (`scopeGatedAdmin` below), so the backend can no longer build this
principal. It is kept as the worst case: the gates below refuse it outside its
scope even if the fold were bypassed, so the tree fix does not rest on the fold
alone. -/
def scopedAdmin : Principal := ⟨7, true, .restricted [1]⟩

/-- No grants at all on the target. -/
def noGrants : Grants := ⟨false, false, false, false⟩

/-- GHSA-8jr5-m466-gr96, fixed: the tree refuses the scoped admin token private
or internal repository 2 outside its scope, as `require_visible` and search do,
and still serves it repository 1 inside its scope. -/
theorem tree_refuses_scoped_admin_outside_scope :
    authorizeTreeRead (some scopedAdmin) .priv 2 noGrants = false ∧
    authorizeTreeRead (some scopedAdmin) .internal 2 noGrants = false ∧
    requireVisible (some scopedAdmin) .priv 2 noGrants = false ∧
    searchAdmits (some scopedAdmin) [1, 2] (fun _ => .priv) (fun _ => noGrants) 2 = false ∧
    authorizeTreeRead (some scopedAdmin) .priv 1 noGrants = true := by
  decide

/-- A non-admin with an action-blind role assignment on private repository 2
(for instance a role without `read`): search lists its artifacts; the tree and
`require_visible` refuse it. -/
def roleOnly : Grants := ⟨true, false, false, false⟩

/-- COUNTEREXAMPLE (search is wider than the tree here; acknowledged in the
Rust). -/
theorem search_admits_role_without_read :
    searchAdmits (some ⟨7, false, .unrestricted⟩) [2] (fun _ => .priv) (fun _ => roleOnly) 2
      = true ∧
    authorizeTreeRead (some ⟨7, false, .unrestricted⟩) .priv 2 roleOnly = false ∧
    requireVisible (some ⟨7, false, .unrestricted⟩) .priv 2 roleOnly = false := by
  decide

/-- The tree is never more permissive than `require_visible`, for any caller,
visibility and grants. -/
theorem tree_within_requireVisible (auth : Option Principal) (v : Visibility) (r : Repo)
    (g : Grants) (h : authorizeTreeRead auth v r g = true) :
    requireVisible auth v r g = true := by
  cases auth with
  | none =>
    cases v <;> simp_all [authorizeTreeRead, treeAccessAllowed, requireVisible,
      publicReadSatisfiesAcl, authenticatedReadSatisfiesAcl, Visibility.allowsAnonymousRead,
      Visibility.allowsAuthenticatedRead]
  | some a =>
    cases hadm : a.isAdmin <;> cases hg : grantsB a.scope r <;>
      cases v <;> simp_all [authorizeTreeRead, treeAccessAllowed, requireVisible,
        publicReadSatisfiesAcl, authenticatedReadSatisfiesAcl, Visibility.allowsAnonymousRead,
        Visibility.allowsAuthenticatedRead]

/-- Hence the token scope confines every non-public tree read. -/
theorem tree_nonpublic_scope_confined (a : Principal) (v : Visibility) (r : Repo) (g : Grants)
    (hv : v ≠ .pub) (h : authorizeTreeRead (some a) v r g = true) : a.scope.grants r := by
  have hrv := tree_within_requireVisible (some a) v r g h
  cases hg : grantsB a.scope r
  · cases v <;> simp_all [requireVisible, Visibility.allowsAnonymousRead]
  · exact (grantsB_iff _ _).mp hg

end ArtifactKeeper.Auth.RepoReadGates
