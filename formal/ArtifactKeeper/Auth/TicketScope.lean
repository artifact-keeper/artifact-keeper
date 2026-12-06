/-!
# Download-ticket scope

A model of `ticket_method_allowed`, `ticket_path_allowed` and the pure
sequence of checks in `try_resolve_ticket_auth`, with the path taken as
`extract_ticket_request_parts` takes it (`OriginalUri::path()`, else
`request.uri().path()`), all in `backend/src/api/middleware/auth.rs`.

The guarantee: a ticket authenticates only a read (`GET`/`HEAD`), and a ticket
bound to a path authenticates only a request for exactly that path: no prefix,
no trailing-slash, case, double-slash or percent-encoding variant.

Both hold for a bound ticket. Two things the guarantee does not cover are kept
as counterexamples: a ticket minted with no `resource_path` (the mint handler
`create_download_ticket` in `backend/src/api/handlers/auth.rs` accepts that
from any caller holding `read:artifacts`) authenticates every read path, and
the binding is to the path alone, so the query string is free.
-/

namespace ArtifactKeeper.Auth.TicketScope

/-- `axum::http::Method`; `other` is any extension method. -/
inductive Method where
  | get | head | post | put | patch | delete | options | trace | connect
  | other (name : String)
  deriving DecidableEq, Repr

/-- `ticket_method_allowed`: `matches!(*method, Method::GET | Method::HEAD)`. -/
def ticketMethodAllowed : Method → Bool
  | .get | .head => true
  | _ => false

/-- `ticket_path_allowed`. Byte equality on the raw (undecoded) path. -/
def ticketPathAllowed (boundPath : Option String) (requestPath : String) : Bool :=
  match boundPath with
  | none => true
  | some p => p == requestPath

/-- The request as the middleware sees it. `path` is the raw path of the
outer URI (`OriginalUri`), `query` everything after `?`. -/
structure Request where
  method : Method
  path : String
  query : String
  deriving DecidableEq, Repr

/-- The row `validate_download_ticket` deletes and returns, reduced to what
the decision reads. `scopeRecorded` is `repo_scope.is_some()`; `ownerActive`
is whether `SELECT ... WHERE id = $1 AND is_active = true` finds the owner. -/
structure Redeemed where
  boundPath : Option String
  scopeRecorded : Bool
  ownerActive : Bool
  deriving DecidableEq, Repr

/-- `try_resolve_ticket_auth`, branch for branch. `redeemed = none` is a ticket
that is unknown, expired or already spent. The result is whether the ticket
authenticates the request. -/
def resolve (req : Request) (redeemed : Option Redeemed) : Bool :=
  if !ticketMethodAllowed req.method then false
  else
    match redeemed with
    | none => false
    | some r =>
      if !ticketPathAllowed r.boundPath req.path then false
      else if !r.scopeRecorded then false
      else r.ownerActive

/-! ## What holds -/

/-- A ticket only ever authenticates `GET` or `HEAD`. -/
theorem resolves_only_reads (req : Request) (r : Option Redeemed)
    (h : resolve req r = true) : req.method = .get ∨ req.method = .head := by
  unfold resolve at h
  cases hm : req.method <;> simp_all [ticketMethodAllowed]

/-- A ticket bound to `p` authenticates a request only when its path is
byte-for-byte `p`. -/
theorem bound_ticket_matches_exactly (req : Request) (r : Redeemed) (p : String)
    (hb : r.boundPath = some p) (h : resolve req (some r) = true) :
    req.path = p := by
  unfold resolve at h
  by_cases hm : ticketMethodAllowed req.method = true
  · by_cases hp : ticketPathAllowed r.boundPath req.path = true
    · simp [ticketPathAllowed, hb] at hp
      exact hp.symm
    · simp [hm, hp] at h
  · simp [hm] at h

/-- The same, as "never a broader path": any request path other than the
bound one is refused, whatever the method and the rest of the row. -/
theorem bound_ticket_refuses_other_paths (req : Request) (r : Redeemed) (p : String)
    (hb : r.boundPath = some p) (hne : req.path ≠ p) :
    resolve req (some r) = false := by
  cases h : resolve req (some r) with
  | false => rfl
  | true => exact absurd (bound_ticket_matches_exactly req r p hb h) hne

/-- No write method is ever authenticated, bound or not. -/
theorem writes_never_resolve (req : Request) (r : Option Redeemed)
    (hw : req.method = .post ∨ req.method = .put ∨ req.method = .patch ∨
      req.method = .delete) :
    resolve req r = false := by
  cases h : resolve req r with
  | false => rfl
  | true =>
    rcases resolves_only_reads req r h with hg | hh <;>
      rcases hw with hw | hw | hw | hw <;> simp_all

/-- A spent, expired or unknown ticket authenticates nothing. -/
theorem unredeemed_never_resolves (req : Request) : resolve req none = false := by
  unfold resolve; cases ticketMethodAllowed req.method <;> rfl

/-- A ticket whose repository scope was never recorded authenticates nothing
(GHSA-2mfv-xg68-gq4p fail-closed). -/
theorem unrecorded_scope_never_resolves (req : Request) (r : Redeemed)
    (hs : r.scopeRecorded = false) : resolve req (some r) = false := by
  unfold resolve
  cases ticketMethodAllowed req.method <;> cases ticketPathAllowed r.boundPath req.path <;>
    simp [hs]

/-! The usual near-misses, each refused for a ticket bound to
`/api/v1/repositories/r/download/a.jar`. -/

def bound : Redeemed := ⟨some "/api/v1/repositories/r/download/a.jar", true, true⟩

def getPath (p : String) : Request := ⟨.get, p, ""⟩

theorem refuses_trailing_slash :
    resolve (getPath "/api/v1/repositories/r/download/a.jar/") (some bound) = false := by
  apply bound_ticket_refuses_other_paths _ _ _ rfl; decide
theorem refuses_prefix_extension :
    resolve (getPath "/api/v1/repositories/r/download/a.jar.asc") (some bound) = false := by
  apply bound_ticket_refuses_other_paths _ _ _ rfl; decide
theorem refuses_parent :
    resolve (getPath "/api/v1/repositories/r/download") (some bound) = false := by
  apply bound_ticket_refuses_other_paths _ _ _ rfl; decide
theorem refuses_case_variant :
    resolve (getPath "/api/v1/repositories/R/download/a.jar") (some bound) = false := by
  apply bound_ticket_refuses_other_paths _ _ _ rfl; decide
theorem refuses_double_slash :
    resolve (getPath "/api/v1/repositories/r//download/a.jar") (some bound) = false := by
  apply bound_ticket_refuses_other_paths _ _ _ rfl; decide
theorem refuses_dot_dot :
    resolve (getPath "/api/v1/repositories/r/download/x/../a.jar") (some bound) = false := by
  apply bound_ticket_refuses_other_paths _ _ _ rfl; decide
theorem refuses_percent_encoded :
    resolve (getPath "/api/v1/repositories/r/download/a%2Ejar") (some bound) = false := by
  apply bound_ticket_refuses_other_paths _ _ _ rfl; decide

/-! ## What the guarantee does not cover -/

/-- A ticket minted with no `resource_path` authenticates a read of any path
at all (the "legacy behaviour" `ticket_path_allowed` documents). Any caller
with `read:artifacts` can mint one: `resource_path` is optional in
`CreateTicketRequest`. The reach is still capped by the owner's identity,
admin dropped and the minting credential's repository scope. -/
theorem unbound_ticket_reaches_any_path (p : String) :
    resolve (getPath p) (some ⟨none, true, true⟩) = true := by
  simp [resolve, getPath, ticketMethodAllowed, ticketPathAllowed]

/-- The binding is to the path alone: one bound ticket authenticates the bound
path with any query string, so on a route whose query selects the resource the
ticket is not bound to one resource. -/
theorem bound_ticket_ignores_query (q : String) :
    resolve ⟨.get, "/api/v1/repositories/r/download/a.jar", q⟩ (some bound) = true := by
  simp [resolve, bound, ticketMethodAllowed, ticketPathAllowed]

end ArtifactKeeper.Auth.TicketScope
