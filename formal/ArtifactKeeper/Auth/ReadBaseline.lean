/-!
# Read baseline and the token's read scope

A model of `read_baseline` (`backend/src/api/handlers/repositories.rs`), the
decision `require_visible` takes before its database lookups, and of
`read_principal` (`backend/src/api/middleware/auth.rs`), which every other read
gate (`repo_visibility_middleware`'s read arm, the listing and member
helpers, the artifact and tree gates) applies to its caller first.

The guarantee (GHSA-cq62-w9h8-9q63): an API token's action scopes are its
ceiling. A credential that may not read artifacts gets exactly the answer an
anonymous caller gets, on every visibility, whatever its owner's grants,
admin flag or repository restriction. A credential that may read gets the
answer it got before the fix. Publishing includes reading: `write:artifacts`
implies `read:artifacts` (`AuthExtension::reads_artifacts`), so a publish-only
token is answered exactly as before.

The pre-fix rule is kept as `readBaselineBefore`, with the counterexample the
authorization matrix (#6862) found: a service account's `trigger:sync` token
read an `internal` repository.

Paired Rust test: `read_baseline_matches_the_lean_vectors` in
`backend/src/api/handlers/read_scope_ceiling_tests.rs` replays every answer in
`formal/vectors/read_baseline.txt`, which `lake exe ak-oracle emit
read_baseline` generates from this model.
-/

namespace ArtifactKeeper.Auth.ReadBaseline

/-- `RepositoryVisibility`: `open` is `public`, `closed` is `private` (both are
Lean keywords). -/
inductive Visibility where
  | open | internal | closed
  deriving DecidableEq, Repr

/-- `ReadCaller`: the facts about an authenticated caller the decision reads. -/
structure Caller where
  /-- The credential carries `read:artifacts` (on the repository configuration
  routes also a repositories scope, `require_config_visible`; on a rejection
  also `promote:artifacts`, `require_visible_for_action`). -/
  readScope : Bool
  /-- The credential carries `write:artifacts`. -/
  writeScope : Bool
  /-- The repository is inside the token's repository restriction. -/
  inScope : Bool
  /-- Global administrator. -/
  isAdmin : Bool
  deriving DecidableEq, Repr

/-- `AuthExtension::reads_artifacts`: publishing includes reading. -/
def Caller.reads (c : Caller) : Bool := c.readScope || c.writeScope

/-- `ReadBaseline`. -/
inductive Baseline where
  | allow
  | hidden
  /-- Readable when the caller holds a grant carrying `read`. -/
  | ifGranted
  /-- Readable when an anonymous read rule admits the request. -/
  | ifAnonymousRule
  deriving DecidableEq, Repr

/-- `read_baseline`. `none` is the anonymous caller. -/
def readBaseline (caller : Option Caller) (vis : Visibility) : Baseline :=
  if vis = .open then .allow
  else
    match caller with
    | some c =>
      if c.reads then
        if !c.inScope then .hidden
        else if vis = .internal || c.isAdmin then .allow
        else .ifGranted
      else .ifAnonymousRule
    | none => .ifAnonymousRule

/-- `require_visible` before GHSA-cq62-w9h8-9q63: the credential's scopes were
never consulted. -/
def readBaselineBefore (caller : Option Caller) (vis : Visibility) : Baseline :=
  if vis = .open then .allow
  else
    match caller with
    | some c =>
      if !c.inScope then .hidden
      else if vis = .internal || c.isAdmin then .allow
      else .ifGranted
    | none => .ifAnonymousRule

/-- `read_principal`: the caller a read is decided for. -/
def readPrincipal (caller : Option Caller) : Option Caller :=
  match caller with
  | some c => if c.reads then some c else none
  | none => none

/-- The matrix's counterexample: a token without the read scope (`trigger:sync`
only), no grant, no restriction, read an `internal` repository. -/
theorem before_no_read_scope_reads_internal :
    readBaselineBefore (some ⟨false, false, true, false⟩) .internal = .allow := by decide

/-- And through its owner's admin flag, a `private` one. -/
theorem before_no_read_scope_admin_reads_private :
    readBaselineBefore (some ⟨false, false, true, true⟩) .closed = .allow := by decide

/-- After the fix the same token gets the anonymous answer. -/
theorem after_no_read_scope_internal_is_anonymous :
    readBaseline (some ⟨false, false, true, false⟩) .internal = .ifAnonymousRule := by decide

/-- The guarantee: a credential that may not read gets the anonymous answer,
on every visibility, whatever else it carries. -/
theorem no_read_scope_is_anonymous (c : Caller) (vis : Visibility) (h : c.reads = false) :
    readBaseline (some c) vis = readBaseline none vis := by
  cases vis <;> simp [readBaseline, h]

/-- Deciding a read for `readPrincipal caller` changes nothing: the gates that
map their caller through `read_principal` and `read_baseline`, which reads the
scope itself, agree. -/
theorem read_principal_agrees (caller : Option Caller) (vis : Visibility) :
    readBaseline (readPrincipal caller) vis = readBaseline caller vis := by
  cases caller with
  | none => rfl
  | some c =>
    cases h : c.reads
    · simp [readPrincipal, h, no_read_scope_is_anonymous c vis h]
    · simp [readPrincipal, h]

/-- Nothing past the anonymous baseline: a credential that may not read is
never allowed a non-public repository outright, nor through a grant. -/
theorem no_read_scope_never_beyond_anonymous (c : Caller) (vis : Visibility)
    (h : c.reads = false) (hv : vis ≠ .open) :
    readBaseline (some c) vis = .ifAnonymousRule := by
  cases vis <;> simp_all [readBaseline]

/-- A token without either artifact scope is answered as anonymous. -/
theorem neither_artifact_scope_is_anonymous (c : Caller) (vis : Visibility)
    (hr : c.readScope = false) (hw : c.writeScope = false) :
    readBaseline (some c) vis = readBaseline none vis :=
  no_read_scope_is_anonymous c vis (by simp [Caller.reads, hr, hw])

/-- Publishing includes reading: a `write:artifacts` token, with or without
`read:artifacts`, is answered exactly as before the fix. -/
theorem write_scope_unchanged (c : Caller) (vis : Visibility) (h : c.writeScope = true) :
    readBaseline (some c) vis = readBaselineBefore (some c) vis := by
  cases vis <;> simp [readBaseline, readBaselineBefore, Caller.reads, h]

/-- A credential that may read is answered exactly as before the fix. -/
theorem read_scope_unchanged (c : Caller) (vis : Visibility) (h : c.reads = true) :
    readBaseline (some c) vis = readBaselineBefore (some c) vis := by
  cases vis <;> simp [readBaseline, readBaselineBefore, h]

/-- The anonymous caller is answered exactly as before the fix. -/
theorem anonymous_unchanged (vis : Visibility) :
    readBaseline none vis = readBaselineBefore none vis := by
  cases vis <;> rfl

/-- Public repositories stay readable by everyone, so the scope ceiling never
leaves a credential below a caller that presents none. -/
theorem public_always_allowed (caller : Option Caller) :
    readBaseline caller .open = .allow := by
  simp [readBaseline]

end ArtifactKeeper.Auth.ReadBaseline
