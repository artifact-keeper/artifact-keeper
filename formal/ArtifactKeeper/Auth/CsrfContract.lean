/-!
# Web-UI CSRF contract

A model of `violates_csrf_contract` and what it reads
(`is_state_changing_method`, `credential_is_session_cookie`,
`declares_same_origin`), next to `resolve_credential` (which `extract_token`
returns from) and `extract_token_from_auth_header`, all in
`backend/src/api/middleware/auth.rs`. Also `classify_token_validation_err`
and what the middleware does with its two outcomes.

The guarantee: a state-changing request that `extract_token` will
authenticate with the session cookie, and that carries no same-origin proof
(`X-Requested-With`, or `Sec-Fetch-Site: same-origin|none`), is refused.

It holds (`cookie_mutation_refused`, `refused_iff`). Before
GHSA-w5vm-m86f-xwmj it did not, for two reasons whose inputs are kept below
and are now refused:

* The contract applied only to a request that looked like a browser
  (`is_browser_request`: `Sec-Fetch-Mode`/`Sec-Fetch-Site` present, or
  `Accept` naming `text/html`). A browser `fetch(..., {mode: "no-cors",
  credentials: "include"})` sends `Accept: */*`, and sends no Fetch Metadata
  to an origin that is not potentially trustworthy (plain HTTP). The
  contract no longer reads `is_browser_request`; `browser_signals_irrelevant`
  states that.
* The exemption tested `X-API-Key` by presence (`has_header_credential`),
  while `extract_token` skips an `X-API-Key` whose value is not visible ASCII
  (`to_str()` fails) and falls through to the cookie. The exemption is now
  decided by the credential `resolve_credential` actually used.

`has_header_credential` is kept in the model because it still decides
`request_carries_credentials` (cache privacy), where counting an unreadable
header is the safe direction; `cookie_but_header_credential_iff` records
exactly where it and `extract_token` disagree.

Header values are abstracted to what the code distinguishes: absent, present
but not visible ASCII (`HeaderValue::to_str` fails), or a string.
-/

namespace ArtifactKeeper.Auth.CsrfContract

inductive Method where
  | get | head | post | put | patch | delete | options | trace | connect
  | other (name : String)
  deriving DecidableEq, Repr

/-- `is_state_changing_method`. -/
def isStateChanging : Method → Bool
  | .post | .put | .patch | .delete => true
  | _ => false

/-- A header as `HeaderMap::get` + `to_str().ok()` sees it. -/
inductive Hdr where
  | absent
  | opaque            -- present, `to_str()` fails (bytes outside visible ASCII)
  | text (s : String)
  deriving DecidableEq, Repr

def Hdr.present : Hdr → Bool
  | .absent => false
  | _ => true

def Hdr.str? : Hdr → Option String
  | .text s => some s
  | _ => none

/-- `ExtractedToken`. -/
inductive Extracted where
  | bearer | apiKey | basic | none | invalid
  deriving DecidableEq, Repr

/-- `extract_token_from_auth_header`, branch for branch. -/
def fromAuthHeader (h : String) : Extracted :=
  if h.startsWith "Bearer " then .bearer
  else if h.startsWith "Token " then .bearer
  else if h.startsWith "ApiKey " then .apiKey
  else if h.startsWith "Basic " || h.startsWith "basic " then .basic
  else if !h.isEmpty && !h.contains ' ' then .bearer
  else .invalid

/-- `Sec-Fetch-Site`, as `declares_same_origin` reads it (after `trim`,
case-insensitively). -/
inductive Site where
  | absent | opaque | sameOrigin | none_ | sameSite | crossSite | other
  deriving DecidableEq, Repr

structure Headers where
  authorization : Hdr
  xApiKey : Hdr
  /-- `session_cookie_token(headers).is_some()`; the one function both
  `extract_token` and `credential_is_session_cookie` call. -/
  sessionCookie : Bool
  secFetchMode : Bool
  secFetchSite : Site
  /-- `Accept` is visible ASCII and, lowercased, contains `text/html`. -/
  acceptHtml : Bool
  xRequestedWith : Bool
  deriving DecidableEq, Repr

/-- `has_header_credential` (presence test; used by
`request_carries_credentials`, no longer by the CSRF contract). -/
def hasHeaderCredential (h : Headers) : Bool :=
  (match h.authorization.str? with
   | some a => fromAuthHeader a != .none
   | none => false)
  || h.xApiKey.present

/-- `is_browser_request`. Still used to choose the 401 challenge; not read by
the CSRF contract. -/
def isBrowserRequest (h : Headers) : Bool :=
  h.secFetchMode || h.secFetchSite != .absent || h.acceptHtml

/-- `declares_same_origin`. -/
def declaresSameOrigin (h : Headers) : Bool :=
  h.secFetchSite == .sameOrigin || h.secFetchSite == .none_

/-- Which credential `resolve_credential` resolves (`CredentialSource`). -/
inductive Source where
  | authorization | apiKey | cookie | none
  deriving DecidableEq, Repr

/-- `resolve_credential`, branch for branch; `extract_token` returns its
token. -/
def extractToken (h : Headers) : Source :=
  match h.authorization.str? with
  | some a =>
    if fromAuthHeader a != .none then .authorization
    else match h.xApiKey.str? with
      | some _ => .apiKey
      | none => if h.sessionCookie then .cookie else .none
  | none =>
    match h.xApiKey.str? with
    | some _ => .apiKey
    | none => if h.sessionCookie then .cookie else .none

/-- `credential_is_session_cookie`: the source `resolve_credential` reports. -/
def credentialIsSessionCookie (h : Headers) : Bool :=
  extractToken h == .cookie

/-- `violates_csrf_contract`. -/
def violates (m : Method) (h : Headers) : Bool :=
  isStateChanging m && credentialIsSessionCookie h
    && !h.xRequestedWith && !declaresSameOrigin h

/-! ## The guarantee -/

/-- Every cookie-authenticated mutation without a same-origin proof is
refused, whatever else the request carries: no hypothesis on browser signals
or on other headers. -/
theorem cookie_mutation_refused (m : Method) (h : Headers)
    (hm : isStateChanging m = true) (hc : extractToken h = .cookie)
    (hx : h.xRequestedWith = false) (hs : declaresSameOrigin h = false) :
    violates m h = true := by
  simp [violates, credentialIsSessionCookie, hm, hc, hx, hs]

/-- The exact shape of what is let through, for a cookie-authenticated
mutation: only the custom header or a same-origin (or `none`) Fetch Metadata
stamp. -/
theorem refused_iff (m : Method) (h : Headers)
    (hm : isStateChanging m = true) (hc : extractToken h = .cookie) :
    violates m h = false ↔
      (h.xRequestedWith = true ∨ declaresSameOrigin h = true) := by
  cases hx : h.xRequestedWith <;> cases hs : declaresSameOrigin h <;>
    simp [violates, credentialIsSessionCookie, hm, hc, hx, hs]

/-- Only a cookie-authenticated mutation is ever refused: reads, and every
request whose credential is a header (or that has none), pass the contract. -/
theorem refused_only_cookie_mutations (m : Method) (h : Headers)
    (hv : violates m h = true) :
    isStateChanging m = true ∧ extractToken h = .cookie := by
  simp [violates, credentialIsSessionCookie] at hv
  exact ⟨hv.1.1.1, hv.1.1.2⟩

/-- A request authenticated by `Authorization` or a readable `X-API-Key` is
never refused (native package clients). -/
theorem header_credential_never_refused (m : Method) (h : Headers)
    (hh : extractToken h = .authorization ∨ extractToken h = .apiKey) :
    violates m h = false := by
  cases hv : violates m h with
  | false => rfl
  | true =>
    have := (refused_only_cookie_mutations m h hv).2
    rcases hh with hh | hh <;> simp_all

/-- Browser signals (`Sec-Fetch-Mode`, `Accept: text/html`) do not change the
decision: a request cannot avoid the contract by not looking like a
browser. -/
theorem browser_signals_irrelevant (m : Method) (h : Headers) (mode html : Bool) :
    violates m { h with secFetchMode := mode, acceptHtml := html } = violates m h := by
  rfl

/-- Cross-site and same-site stamps are never same-origin proofs. -/
theorem crossSite_not_same_origin (h : Headers)
    (hs : h.secFetchSite = .crossSite ∨ h.secFetchSite = .sameSite) :
    declaresSameOrigin h = false := by
  rcases hs with hs | hs <;> simp [declaresSameOrigin, hs]

/-! ## The inputs that were not refused before GHSA-w5vm-m86f-xwmj -/

/-- A cross-site `fetch` with `mode: "no-cors"` to a plain-HTTP origin: the
cookie, `Accept: */*`, no Fetch Metadata, no custom header. -/
def noCorsOverHttp : Headers :=
  { authorization := .absent, xApiKey := .absent, sessionCookie := true,
    secFetchMode := false, secFetchSite := .absent, acceptHtml := false,
    xRequestedWith := false }

theorem noCors_is_cookie_authenticated : extractToken noCorsOverHttp = .cookie := by decide
theorem noCors_not_a_browser : isBrowserRequest noCorsOverHttp = false := by decide
theorem noCors_post_refused : violates .post noCorsOverHttp = true := by decide

/-- A browser request carrying the cookie and an `X-API-Key` whose value is
not visible ASCII. -/
def opaqueApiKey : Headers :=
  { authorization := .absent, xApiKey := .opaque, sessionCookie := true,
    secFetchMode := true, secFetchSite := .crossSite, acceptHtml := true,
    xRequestedWith := false }

theorem opaqueApiKey_is_cookie_authenticated : extractToken opaqueApiKey = .cookie := by decide
theorem opaqueApiKey_has_header_credential : hasHeaderCredential opaqueApiKey = true := by decide
theorem opaqueApiKey_post_refused : violates .post opaqueApiKey = true := by decide

/-! ## Where the presence test and `extract_token` disagree -/

/-- `extract_token_from_auth_header` never answers `None`: any visible-ASCII
`Authorization` is a header credential. -/
theorem fromAuthHeader_ne_none (a : String) : fromAuthHeader a ≠ .none := by
  intro h
  unfold fromAuthHeader at h
  repeat' (split at h)
  all_goals cases h

/-- The cookie is the credential while the presence test sees a header
credential only with an opaque `X-API-Key`. Harmless for
`request_carries_credentials` (both say "credentialed"); the reason the CSRF
contract no longer reads `has_header_credential`. -/
theorem cookie_but_header_credential_iff (h : Headers) :
    (extractToken h = .cookie ∧ hasHeaderCredential h = true) ↔
      (h.xApiKey = .opaque ∧ h.sessionCookie = true ∧ h.authorization.str? = none) := by
  rcases h with ⟨auth, key, cookie, sfm, sfs, acc, xrw⟩
  cases auth <;> cases key <;> cases cookie <;>
    simp [extractToken, hasHeaderCredential, Hdr.str?, Hdr.present, fromAuthHeader_ne_none]

/-! ## `classify_token_validation_err` -/

/-- `AppError`, reduced to what the classifier reads. -/
inductive AppErr where
  | serviceUnavailable | dbUnavailable | authentication | unauthorized | database | internal
  deriving DecidableEq, Repr

inductive TokenAuthError where
  | invalid | overloaded
  deriving DecidableEq, Repr

/-- `classify_token_validation_err`. -/
def classify : AppErr → TokenAuthError
  | .serviceUnavailable => .overloaded
  | .dbUnavailable => .overloaded
  | _ => .invalid

/-- What `auth_middleware` does with each outcome: a 503, or the header
result becomes an error and the request falls back to `?ticket=` (a 401
without one). Neither proceeds on the failed token's identity. -/
inductive Response where
  | unavailable503 | ticketFallbackElse401 | proceedAsToken
  deriving DecidableEq, Repr

def respond : TokenAuthError → Response
  | .overloaded => .unavailable503
  | .invalid => .ticketFallbackElse401

/-- A failed token validation never proceeds on that token's identity. -/
theorem failed_validation_never_proceeds (e : AppErr) :
    respond (classify e) ≠ .proceedAsToken := by
  cases e <;> decide

end ArtifactKeeper.Auth.CsrfContract
