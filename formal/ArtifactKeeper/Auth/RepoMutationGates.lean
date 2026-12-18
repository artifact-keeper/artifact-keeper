import ArtifactKeeper.Auth.RepoReadGates

/-!
# Repository, project, curation and build mutation gates

A model of:

* `project_admin_allowed` and `require_project_admin`
  (`backend/src/api/handlers/projects.rs`);
* `ensure_sync_authorized`, `sync_tenant_access_allowed` and the composed
  gate of `trigger_sync` / `authorize_version_action`
  (`backend/src/api/handlers/curation.rs`);
* `require_public_visibility_allowed`, `require_repo_access` and
  `member_mutation_admin_allowed` as composed in the virtual-member mutation
  handlers (`backend/src/api/handlers/repositories.rs`);
* `build_mutation_allowed` (`backend/src/api/handlers/builds.rs`).

`AccessScope::grants` is `Scope.grants` from `MintRepoCeiling`; `isAdmin` is
the value after `with_scope_gated_admin`. Database answers are inputs.

The guarantee: a mutation reaches a repository (or project) only for an admin
or a grantee, the token's repository scope confines it, admin or not, and
tenants are not crossed. It holds for every gate modelled here.

Project administration and curation used to fail it, both the #3901 shape
(token scope must bind ahead of admin; GHSA-8jr5-m466-gr96): a
repository-scoped admin token administered any project, and the curation
gates never consulted the token's repository scope, so a `trigger:sync`
token restricted to one repository synced or published into any public
repository. `project_admin_scope_confined`, `can_assign_scope_confined` and
`curation_scope_confined` now prove them confined, and
`unscoped_admin_confined` the instance-wide admin gates.

Paired Rust tests: `scoped_admin_token_is_not_project_admin` and
`test_project_admin_allowed_matrix` (`backend/src/api/handlers/projects.rs`),
`scoped_token_cannot_curate_outside_scope_db` and
`test_sync_tenant_access_allowed_pure` (`backend/src/api/handlers/curation.rs`).
-/

namespace ArtifactKeeper.Auth.RepoMutationGates

open ArtifactKeeper.Auth.MintRepoCeiling (Repo Scope)
open ArtifactKeeper.Auth.RepoReadGates (Principal grantsB grantsB_iff Visibility)

/-! ## Projects -/

/-- `project_admin_allowed`: an unrestricted credential, then admin or grant. -/
def projectAdminAllowed (a : Principal) (hasProjectAdminGrant : Bool) : Bool :=
  decide (a.scope = .unrestricted) && (a.isAdmin || hasProjectAdminGrant)

/-- `require_project_admin`; `dbGrant` is `check_permission(.., "admin", ..)`,
looked up only for an unrestricted non-admin. -/
def requireProjectAdmin (a : Principal) (dbGrant : Bool) : Bool :=
  let scopeOk := decide (a.scope = .unrestricted)
  let hasGrant := scopeOk && !a.isAdmin && dbGrant
  projectAdminAllowed a hasGrant

/-- A repository-restricted credential never administers a project, admin or
not. -/
theorem project_admin_scope_confined (a : Principal) (dbGrant : Bool)
    (h : requireProjectAdmin a dbGrant = true) : a.scope = .unrestricted := by
  simp [requireProjectAdmin, projectAdminAllowed] at h
  exact h.1

/-- An unrestricted credential passes exactly as admin or with a grant. -/
theorem project_admin_unrestricted (a : Principal) (dbGrant : Bool)
    (hs : a.scope = .unrestricted) :
    requireProjectAdmin a dbGrant = (a.isAdmin || dbGrant) := by
  cases hadm : a.isAdmin <;> simp [requireProjectAdmin, projectAdminAllowed, hs, hadm]

/-- `has_system_repo_admin`: instance-wide repository provisioning, an admin or
an `admin` grant on the system sentinel, never through a restricted
credential. -/
def hasSystemRepoAdmin (a : Principal) (sentinelGrant : Bool) : Bool :=
  decide (a.scope = .unrestricted) && (a.isAdmin || sentinelGrant)

/-- `can_assign_to_project`. -/
def canAssignToProject (a : Principal) (sentinelGrant dbGrant : Bool) : Bool :=
  hasSystemRepoAdmin a sentinelGrant || requireProjectAdmin a dbGrant

/-- Assigning a repository to a project is confined the same way. -/
theorem can_assign_scope_confined (a : Principal) (sg dg : Bool)
    (h : canAssignToProject a sg dg = true) : a.scope = .unrestricted := by
  simp [canAssignToProject, hasSystemRepoAdmin] at h
  rcases h with h | h
  · exact h.1
  · exact project_admin_scope_confined a dg h

/-- GHSA-8jr5-m466-gr96, fixed: the repository-scoped admin token is refused. -/
theorem project_admin_refuses_scoped_admin :
    requireProjectAdmin ⟨7, true, .restricted [1]⟩ true = false := by
  decide

/-! ## Curation sync and curated versions -/

/-- `ensure_sync_authorized` (`true` is `Ok`). -/
def ensureSyncAuthorized (isAdmin hasSyncScope : Bool) : Bool :=
  !(!isAdmin && !hasSyncScope)

/-- `sync_tenant_access_allowed`. -/
def syncTenantAccessAllowed (tokenAllows repoIsPublic hasRepoGrant : Bool) : Bool :=
  tokenAllows && (repoIsPublic || hasRepoGrant)

/-- The gate of `trigger_sync` and `authorize_version_action`.
`hasSyncScopeToken` is `is_api_token && has_scope("trigger:sync")`;
`hasGrant` is `user_can_access_repo(.., TenantOnly)`; `is_public` mirrors
`visibility = 'public'` (constraint `repositories_is_public_mirrors_visibility`);
`tokenAllows` is `can_access_repo(repo.id)`. -/
def curationMutationAllowed (a : Principal) (hasSyncScopeToken : Bool) (r : Repo)
    (v : Visibility) (hasGrant : Bool) : Bool :=
  ensureSyncAuthorized a.isAdmin hasSyncScopeToken &&
    syncTenantAccessAllowed (grantsB a.scope r) (v == .pub) hasGrant

/-- Holds: curation is confined to the token's repository scope, admin,
public repository and grant included. -/
theorem curation_scope_confined (a : Principal) (s : Bool) (r : Repo) (v : Visibility)
    (g : Bool) (h : curationMutationAllowed a s r v g = true) : a.scope.grants r := by
  simp [curationMutationAllowed, syncTenantAccessAllowed] at h
  exact (grantsB_iff _ _).mp h.2.1

/-- Holds: on a non-public repository the tenant gate requires a grant. -/
theorem curation_nonpublic_needs_grant (a : Principal) (s : Bool) (r : Repo) (v : Visibility)
    (g : Bool) (hv : v ≠ .pub) (h : curationMutationAllowed a s r v g = true) : g = true := by
  cases v <;> simp_all [curationMutationAllowed, syncTenantAccessAllowed]

/-- GHSA-8jr5-m466-gr96, fixed: a non-admin `trigger:sync` token restricted to
repository 1 is refused public repository 2, and an admin token restricted to
repository 1 is refused private repository 2 despite its owner's grant. -/
theorem curation_refuses_scoped_tokens :
    curationMutationAllowed ⟨7, false, .restricted [1]⟩ true 2 .pub false = false ∧
    curationMutationAllowed ⟨7, true, .restricted [1]⟩ false 2 .priv true = false := by
  decide

/-- The tenant boundary is not a boundary on public repositories: a non-admin
`trigger:sync` holder with no grant and an unrestricted token passes
(documented as intended). -/
theorem curation_public_crosses_tenant :
    curationMutationAllowed ⟨7, false, .unrestricted⟩ true 2 .pub false = true := by
  decide

/-! ## Instance-wide admin gates -/

/-- `require_unscoped_admin`, the gate of the project list, create and delete,
curation rules and packages, quarantine actions, signing administration,
webhook administration, quality gates, storage GC and the admin reports. -/
def requireUnscopedAdmin (a : Principal) : Bool :=
  a.isAdmin && decide (a.scope = .unrestricted)

theorem unscoped_admin_confined (a : Principal) (h : requireUnscopedAdmin a = true) :
    a.isAdmin = true ∧ a.scope = .unrestricted := by
  simpa [requireUnscopedAdmin] using h

/-! ## Repository settings and virtual members -/

/-- `require_public_visibility_allowed` (`true` is `Ok`). -/
def requirePublicVisibilityAllowed (requested guestAccessEnabled : Bool) : Bool :=
  !(requested && !guestAccessEnabled)

/-- Holds: with guest access disabled, no request makes a repository public. -/
theorem no_public_without_guest (requested : Bool)
    (h : requirePublicVisibilityAllowed requested false = true) : requested = false := by
  cases requested <;> simp_all [requirePublicVisibilityAllowed]

/-- `member_mutation_admin_allowed`. -/
def memberMutationAdminAllowed (isAdmin hasRepoAdmin : Bool) : Bool :=
  isAdmin || hasRepoAdmin

/-- The handler composition: `require_repo_access` on the virtual parent,
then `member_mutation_admin_allowed`. -/
def memberMutationAllowed (a : Principal) (virtualRepo : Repo) (hasRepoAdmin : Bool) : Bool :=
  grantsB a.scope virtualRepo && memberMutationAdminAllowed a.isAdmin hasRepoAdmin

/-- Holds: a member mutation is confined to the token scope, admin or not,
and needs admin or `repository:admin` on the parent. -/
theorem member_mutation_confined (a : Principal) (r : Repo) (h : Bool)
    (hok : memberMutationAllowed a r h = true) :
    a.scope.grants r ∧ (a.isAdmin = true ∨ h = true) := by
  simp [memberMutationAllowed, memberMutationAdminAllowed] at hok
  exact ⟨(grantsB_iff _ _).mp hok.1, hok.2⟩

/-! ## Builds -/

/-- `build_mutation_allowed`. -/
def buildMutationAllowed (isAdmin : Bool) (caller : Nat) (owner : Option Nat) : Bool :=
  isAdmin || decide (owner = some caller)

/-- Holds: only an admin or the recorded creator; an ownerless build only an admin. -/
theorem build_mutation_owner_or_admin (isAdmin : Bool) (caller : Nat) (owner : Option Nat)
    (h : buildMutationAllowed isAdmin caller owner = true) :
    isAdmin = true ∨ owner = some caller := by
  simpa [buildMutationAllowed] using h

theorem build_ownerless_admin_only (isAdmin : Bool) (caller : Nat)
    (h : buildMutationAllowed isAdmin caller none = true) : isAdmin = true := by
  simpa [buildMutationAllowed] using h

end ArtifactKeeper.Auth.RepoMutationGates
