/-!
# Web-UI CSRF contract

A model of `violates_csrf_contract` and what it reads
(`is_cors_simple_mutation`, `content_type_is_safelisted`,
`credential_is_session_cookie`, `declares_same_origin`), next to
`resolve_credential` (which `extract_token` returns from) and
`extract_token_from_auth_header`, all in
`backend/src/api/middleware/auth.rs`. Also `classify_token_validation_err`
and what the middleware does with its two outcomes.

The guarantee, for a request that `extract_token` will authenticate with
the session cookie and that carries no same-origin proof (`X-Requested-With`,
or `Sec-Fetch-Site: same-origin|none`):

* with any other `Sec-Fetch-Site` stamp, every state-changing method is
  refused, whatever the `Content-Type` (`foreign_stamp_refuses_every_mutation`);
* with no `Sec-Fetch-Site`, every request another origin can make the browser
  send without a CORS preflight (a `POST` with no `Content-Type` or a
  safelisted one) is refused (`simple_cookie_mutation_refused`). A mutation
  that must be preflighted is left to the CORS layer
  (`preflighted_methods_pass`), which is sound only while the CORS layer lets
  no attacker origin make a credentialed request: true in production, not
  for private-network origins in development mode.

It holds (`refused_iff`). Before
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
but not visible ASCII (`HeaderValue::to_str` fails), or a string. The
`Content-Type` is abstracted to the classes `content_type_is_safelisted`
tells apart; the string parsing itself (essence before `;`, trimmed,
case-insensitive, token check) is covered by the Rust test
`csrf_post_needs_the_proof_only_for_a_safelisted_content_type`.
-/

namespace ArtifactKeeper.Auth.CsrfContract

inductive Method where
  | get | head | post | put | patch | delete | options | trace | connect
  | other (name : String)
  deriving DecidableEq, Repr

/-- `Content-Type`, as `content_type_is_safelisted` classifies it. -/
inductive ContentType where
  | absent
  | repeated          -- more than one `Content-Type` header
  | opaque            -- `to_str()` fails
  | unparseable       -- essence is not one `type/subtype` pair of tokens
  | formUrlencoded | multipart | textPlain   -- the CORS-safelisted essences
  | other             -- any other parseable essence (`application/json`, ...)
  deriving DecidableEq, Repr

/-- `content_type_is_safelisted`: fails closed on everything it cannot read. -/
def contentTypeSafelisted : ContentType → Bool
  | .other => false
  | _ => true

/-- `is_state_changing_method`. -/
def isStateChanging : Method → Bool
  | .post | .put | .patch | .delete => true
  | _ => false

/-- `is_cors_simple_mutation`. -/
def isSimpleMutation (m : Method) (ct : ContentType) : Bool :=
  m == .post && contentTypeSafelisted ct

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
  contentType : ContentType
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

/-- The method rule `violates_csrf_contract` applies once the cookie is the
credential and no proof is present: every mutation when `Sec-Fetch-Site` is
present (a value `to_str` cannot read included), only a simple one when it is
absent. -/
def methodRule (m : Method) (h : Headers) : Bool :=
  if h.secFetchSite = .absent then isSimpleMutation m h.contentType else isStateChanging m

/-- `violates_csrf_contract`. -/
def violates (m : Method) (h : Headers) : Bool :=
  credentialIsSessionCookie h && !h.xRequestedWith && !declaresSameOrigin h
    && methodRule m h

/-! ## What a cross-origin page can send without a preflight

The Fetch standard's "simple" request, restricted to mutations: method
`POST` and a `Content-Type` that is absent or whose essence is one of the
three safelisted types. (`PUT`/`PATCH`/`DELETE` are not CORS-safelisted
methods, and a `no-cors` request with one is a `TypeError`.) -/

def unpreflightedMutation (m : Method) (ct : ContentType) : Prop :=
  m = .post ∧ (ct = .absent ∨ ct = .formUrlencoded ∨ ct = .multipart ∨ ct = .textPlain)

/-! ## The classifiers, case by case

Each table below is the whole classifier, stated as a theorem so a change to
any row fails the build. The oracle vectors (`vectors/csrf_contract.txt`)
replay the same rows through the Rust functions, so a change on either side
fails one of the two. -/

/-- Only a parseable, non-safelisted essence is not safelisted: an absent,
repeated, unreadable or unparseable `Content-Type` fails closed. -/
theorem contentTypeSafelisted_eq_false_iff (ct : ContentType) :
    contentTypeSafelisted ct = false ↔ ct = .other := by
  cases ct <;> simp [contentTypeSafelisted]

/-- `same-origin` and `none` are the only proofs `Sec-Fetch-Site` can carry:
`same-site`, `cross-site`, any other value, an unreadable one and an absent
header are not. -/
theorem declaresSameOrigin_iff (h : Headers) :
    declaresSameOrigin h = true ↔ (h.secFetchSite = .sameOrigin ∨ h.secFetchSite = .none_) := by
  rcases h with ⟨auth, key, cookie, sfm, sfs, acc, xrw, ct⟩
  cases sfs <;> simp [declaresSameOrigin]

/-- `none` (a user-initiated navigation) is a proof. -/
theorem none_is_proof (h : Headers) :
    declaresSameOrigin { h with secFetchSite := .none_ } = true := by
  simp [declaresSameOrigin]

/-- The state-changing methods are exactly `POST`, `PUT`, `PATCH`, `DELETE`. -/
theorem isStateChanging_iff (m : Method) :
    isStateChanging m = true ↔ (m = .post ∨ m = .put ∨ m = .patch ∨ m = .delete) := by
  cases m <;> simp [isStateChanging]

/-- A simple mutation is a state-changing one. -/
theorem simple_is_state_changing (m : Method) (ct : ContentType)
    (hs : isSimpleMutation m ct = true) : isStateChanging m = true := by
  cases m <;> simp_all [isSimpleMutation, isStateChanging]

/-- The Rust classifier covers every unpreflighted mutation. -/
theorem unpreflighted_is_simple (m : Method) (ct : ContentType)
    (hu : unpreflightedMutation m ct) : isSimpleMutation m ct = true := by
  rcases hu with ⟨rfl, hct | hct | hct | hct⟩ <;> subst hct <;> rfl

/-! ## The guarantee -/

/-- Every simple mutation authenticated by the cookie and without a
same-origin proof is refused, whatever else the request carries: no
hypothesis on browser signals, on Fetch Metadata or on other headers. -/
theorem simple_cookie_mutation_refused (m : Method) (h : Headers)
    (hm : isSimpleMutation m h.contentType = true) (hc : extractToken h = .cookie)
    (hx : h.xRequestedWith = false) (hs : declaresSameOrigin h = false) :
    violates m h = true := by
  have := simple_is_state_changing m _ hm
  by_cases ha : h.secFetchSite = .absent <;>
    simp [violates, methodRule, credentialIsSessionCookie, hm, hc, hx, hs, ha, this]

/-- In particular every request a cross-origin page can send without a
preflight, riding the cookie and carrying no proof, is refused. -/
theorem unpreflighted_cookie_mutation_refused (m : Method) (h : Headers)
    (hu : unpreflightedMutation m h.contentType) (hc : extractToken h = .cookie)
    (hx : h.xRequestedWith = false) (hs : declaresSameOrigin h = false) :
    violates m h = true :=
  simple_cookie_mutation_refused m h (unpreflighted_is_simple m _ hu) hc hx hs

/-- When the browser stamps `Sec-Fetch-Site` with anything but
`same-origin`/`none`, every cookie-authenticated mutation without the custom
header is refused, preflighted or not: the rule that covers a credentialed
preflight the development-mode CORS layer lets through. -/
theorem foreign_stamp_refuses_every_mutation (m : Method) (h : Headers)
    (hm : isStateChanging m = true) (hp : h.secFetchSite ≠ .absent)
    (hc : extractToken h = .cookie) (hx : h.xRequestedWith = false)
    (hs : declaresSameOrigin h = false) : violates m h = true := by
  simp [violates, methodRule, credentialIsSessionCookie, hm, hp, hc, hx, hs]

/-- The exact shape of what is refused, for a cookie-authenticated request:
no custom header, no same-origin (or `none`) stamp, and a mutation that is
simple when there is no stamp and any mutation when there is one. -/
theorem refused_iff (m : Method) (h : Headers) (hc : extractToken h = .cookie) :
    violates m h = true ↔
      (h.xRequestedWith = false ∧ declaresSameOrigin h = false ∧
        (if h.secFetchSite = .absent then isSimpleMutation m h.contentType
          else isStateChanging m) = true) := by
  cases hx : h.xRequestedWith <;> cases hs : declaresSameOrigin h <;>
    simp [violates, methodRule, credentialIsSessionCookie, hc, hx, hs]

/-- Only a cookie-authenticated mutation is ever refused. -/
theorem refused_only_cookie_mutations (m : Method) (h : Headers)
    (hv : violates m h = true) :
    isStateChanging m = true ∧ extractToken h = .cookie := by
  simp only [violates, credentialIsSessionCookie, methodRule, Bool.and_eq_true,
    beq_iff_eq] at hv
  refine ⟨?_, hv.1.1.1⟩
  have hr := hv.2
  split at hr
  · exact simple_is_state_changing m _ hr
  · exact hr

/-- Reads (and every other safe method) are never refused. -/
theorem safe_methods_pass (m : Method) (h : Headers) (hm : isStateChanging m = false) :
    violates m h = false := by
  cases hv : violates m h with
  | false => rfl
  | true => simp [(refused_only_cookie_mutations m h hv).1] at hm

/-- Without Fetch Metadata, preflighted methods are never refused by the
contract (the CORS preflight is their protection). -/
theorem preflighted_methods_pass (m : Method) (h : Headers)
    (ha : h.secFetchSite = .absent) (hm : m = .put ∨ m = .patch ∨ m = .delete) :
    violates m h = false := by
  rcases hm with rfl | rfl | rfl <;> simp [violates, methodRule, isSimpleMutation, ha]

/-- Without Fetch Metadata, a `POST` with a non-safelisted `Content-Type`
(JSON, binary) is never refused: the iOS app's JSON login with a stale cookie
passes. -/
theorem preflighted_content_type_passes (h : Headers) (m : Method)
    (ha : h.secFetchSite = .absent) (hct : h.contentType = .other) :
    violates m h = false := by
  simp [violates, methodRule, isSimpleMutation, contentTypeSafelisted, ha, hct]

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

/-- A cross-site `fetch` with `mode: "no-cors"` and a `FormData` body to a
plain-HTTP origin: the cookie, `Accept: */*`, a multipart body, no Fetch
Metadata, no custom header. -/
def noCorsOverHttp : Headers :=
  { authorization := .absent, xApiKey := .absent, sessionCookie := true,
    secFetchMode := false, secFetchSite := .absent, acceptHtml := false,
    xRequestedWith := false, contentType := .multipart }

theorem noCors_is_cookie_authenticated : extractToken noCorsOverHttp = .cookie := by decide
theorem noCors_not_a_browser : isBrowserRequest noCorsOverHttp = false := by decide
theorem noCors_post_refused : violates .post noCorsOverHttp = true := by decide

/-- A browser request carrying the cookie and an `X-API-Key` whose value is
not visible ASCII, with no body. -/
def opaqueApiKey : Headers :=
  { authorization := .absent, xApiKey := .opaque, sessionCookie := true,
    secFetchMode := true, secFetchSite := .crossSite, acceptHtml := true,
    xRequestedWith := false, contentType := .absent }

theorem opaqueApiKey_is_cookie_authenticated : extractToken opaqueApiKey = .cookie := by decide
theorem opaqueApiKey_has_header_credential : hasHeaderCredential opaqueApiKey = true := by decide
theorem opaqueApiKey_post_refused : violates .post opaqueApiKey = true := by decide

/-! ## The development-mode shapes the content-type-only rule let through

With `ENVIRONMENT=development` the CORS layer allows credentials for any
private-network or loopback origin, so a page on another port of the same
host (same-site, so it gets the `SameSite=Strict` cookie) can preflight. -/

/-- A JSON `POST /api/v1/auth/tokens` from a same-site page. -/
def sameSiteJsonMint : Headers :=
  { authorization := .absent, xApiKey := .absent, sessionCookie := true,
    secFetchMode := true, secFetchSite := .sameSite, acceptHtml := false,
    xRequestedWith := false, contentType := .other }

theorem sameSiteJsonMint_refused : violates .post sameSiteJsonMint = true := by decide
theorem sameSiteDelete_refused :
    violates .delete { sameSiteJsonMint with contentType := .absent } = true := by decide

/-- The same JSON `POST` from a client that sends no Fetch Metadata (the iOS
app) passes. -/
theorem jsonPost_without_stamp_passes :
    violates .post { sameSiteJsonMint with secFetchSite := .absent, secFetchMode := false }
      = false := by decide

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
  rcases h with ⟨auth, key, cookie, sfm, sfs, acc, xrw, ct⟩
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
