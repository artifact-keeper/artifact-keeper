import ArtifactKeeper.Auth.RepoReadGates

/-!
# Blast-radius exposure classification

A model of `classify_access_scope`, `is_effectively_everyone`,
`classify_exposure` and their composition in `accessible_users_core`
(`backend/src/api/handlers/admin_security.rs`).

The guarantee: the accessible-users report never presents a repository that
every authenticated principal can read as an enumerable list of grantees
(which would understate a CVE's reach). The composition holds it, because
`accessible_users_core` returns `everyone` for `allows_authenticated_read`
before calling `classify_exposure`. `classify_exposure` alone does not:
`exposure_alone_understates_internal` is an `internal` repository it calls
`enumerable`. That guard is therefore load-bearing.

The `effectively-everyone` threshold uses `Float` in Rust; it is modelled over
naturals as `10 * accessible ≥ 9 * active`, the same comparison for the
non-negative counts the SQL returns.
-/

namespace ArtifactKeeper.Auth.ExposureClassification

open ArtifactKeeper.Auth.RepoReadGates (Visibility)

/-- `classify_access_scope`. -/
def classifyAccessScope (v : Visibility) (hasAclRules : Bool) : String :=
  match v with
  | .pub => "public"
  | .internal => "internal"
  | .priv => if hasAclRules then "restricted_acl" else "restricted_roles"

/-- `is_effectively_everyone`. -/
def isEffectivelyEveryone (accessible active : Nat) : Bool :=
  active > 0 && 10 * accessible ≥ 9 * active

/-- `classify_exposure`. -/
def classifyExposure (accessScope : String) (accessible active : Nat) : String :=
  if accessScope == "public" then "everyone"
  else if isEffectivelyEveryone accessible active then "effectively-everyone"
  else "enumerable"

/-- The exposure `accessible_users_core` reports. -/
def coreExposure (v : Visibility) (hasAclRules : Bool) (accessible active : Nat) : String :=
  if v.allowsAuthenticatedRead then "everyone"
  else classifyExposure (classifyAccessScope v hasAclRules) accessible active

/-- Holds: the report never enumerates a public or internal repository. -/
theorem core_never_enumerates_world_readable (v : Visibility) (acl : Bool) (n m : Nat)
    (hv : v ≠ .priv) : coreExposure v acl n m = "everyone" := by
  cases v <;> simp_all [coreExposure, Visibility.allowsAuthenticatedRead]

/-- `classify_exposure` alone would enumerate an internal repository
(unreachable today because of the guard in the caller). -/
theorem exposure_alone_understates_internal :
    classifyExposure (classifyAccessScope .internal false) 1 100 = "enumerable" := by
  decide

end ArtifactKeeper.Auth.ExposureClassification
