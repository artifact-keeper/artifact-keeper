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

The other ambient credential, an HTTP `Basic` credential the browser cached
from its native prompt, has its own rule (`violatesBasic`,
GHSA-755g-4f83-vxj7): a mutation it authenticates is refused when
`Sec-Fetch-Site` is present and not `same-origin`/`none`, or absent or `none`
with a foreign `Origin` (`basic_refused_iff`), and a request with neither header,
which is every native client, passes (`native_client_never_refused_by_basic`).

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

/-! ## The `Basic` credential a browser cached (GHSA-755g-4f83-vxj7)

A browser that once answered the native prompt a `WWW-Authenticate: Basic`
challenge raises keeps the credential and re-sends it, unasked, on later
requests to the origin, a cross-site form `POST` included. It is the one
header credential a browser attaches by itself, so `violates_basic_csrf_contract`
refuses a mutation it authenticates when the browser marks the request as sent
by another origin. `csrf_guard` applies both rules (`guard`). -/

/-- `Origin`, as `origin_is_request_origin` classifies it against `Host` (or
the URI authority): absent, the request's own origin, or anything else
(`null`, unreadable, another host or port, not a bare `scheme://authority`).
The string comparison itself is covered by the Rust tests
`basic_csrf_origin_decides_without_fetch_metadata` and
`basic_csrf_origin_falls_back_to_the_uri_authority`. -/
inductive OriginClass where
  | absent | same | foreign
  deriving DecidableEq, Repr

/-- `credential_is_basic_authorization`: `resolve_credential` reports the
`Authorization` header and it parses as `Basic`. -/
def credentialIsBasic (h : Headers) : Bool :=
  match h.authorization.str? with
  | some a => fromAuthHeader a == .basic
  | none => false

/-- `violates_basic_csrf_contract`: with no stamp, or the stamp `none` (no
page initiated the request), `Origin` decides; any other stamp decides by
itself. -/
def violatesBasic (m : Method) (h : Headers) (o : OriginClass) : Bool :=
  isStateChanging m && credentialIsBasic h &&
    (if h.secFetchSite = .absent ∨ h.secFetchSite = .none_ then o == .foreign
      else !declaresSameOrigin h)

/-- `csrf_guard` (outside the SAML ACS exemption): either rule refuses. -/
def guard (m : Method) (h : Headers) (o : OriginClass) : Bool :=
  violates m h || violatesBasic m h o

/-- A `Basic` header is the credential `extract_token` uses. -/
theorem basic_is_the_credential (h : Headers) (hb : credentialIsBasic h = true) :
    extractToken h = .authorization := by
  unfold credentialIsBasic at hb
  unfold extractToken
  split at hb
  · next a ha =>
    simp only [beq_iff_eq] at hb
    simp [hb]
  · cases hb

/-- So the two rules never both apply: a `Basic` request is never
cookie-authenticated. -/
theorem basic_never_cookie_refused (m : Method) (h : Headers)
    (hb : credentialIsBasic h = true) : violates m h = false := by
  cases hv : violates m h with
  | false => rfl
  | true =>
    have := (refused_only_cookie_mutations m h hv).2
    simp [basic_is_the_credential h hb] at this

/-- With a `Sec-Fetch-Site` stamp other than `same-origin`/`none`, every
`Basic`-authenticated mutation is refused, whatever `Origin` says. -/
theorem basic_foreign_stamp_refused (m : Method) (h : Headers) (o : OriginClass)
    (hm : isStateChanging m = true) (hb : credentialIsBasic h = true)
    (hp : h.secFetchSite ≠ .absent) (hs : declaresSameOrigin h = false) :
    violatesBasic m h o = true := by
  have hn : h.secFetchSite ≠ .none_ := by
    intro e; simp [declaresSameOrigin, e] at hs
  simp [violatesBasic, hm, hb, hp, hn, hs]

/-- Without Fetch Metadata, a foreign `Origin` refuses every
`Basic`-authenticated mutation (a plain-HTTP origin; browsers send `Origin` on
every `POST`). -/
theorem basic_foreign_origin_refused (m : Method) (h : Headers)
    (hm : isStateChanging m = true) (hb : credentialIsBasic h = true)
    (ha : h.secFetchSite = .absent) : violatesBasic m h .foreign = true := by
  simp [violatesBasic, hm, hb, ha]

/-- With the stamp `none`, a foreign `Origin` refuses every
`Basic`-authenticated mutation: `none` says no page initiated the request, and
the `Origin` says one did. -/
theorem basic_none_stamp_foreign_origin_refused (m : Method) (h : Headers)
    (hm : isStateChanging m = true) (hb : credentialIsBasic h = true)
    (hn : h.secFetchSite = .none_) : violatesBasic m h .foreign = true := by
  simp [violatesBasic, hm, hb, hn]

/-- The exact shape of what the `Basic` rule refuses. -/
theorem basic_refused_iff (m : Method) (h : Headers) (o : OriginClass) :
    violatesBasic m h o = true ↔
      (isStateChanging m = true ∧ credentialIsBasic h = true ∧
        (if h.secFetchSite = .absent ∨ h.secFetchSite = .none_ then o = .foreign
          else declaresSameOrigin h = false)) := by
  by_cases ha : h.secFetchSite = .absent ∨ h.secFetchSite = .none_ <;>
    simp [violatesBasic, ha, and_assoc]

/-- A request with neither `Sec-Fetch-Site` nor `Origin`, which is what every
native client sends, is never refused by the `Basic` rule, whatever its
method, credential, `Content-Type`, `Sec-Fetch-Mode` or `Accept`. -/
theorem native_client_never_refused_by_basic (m : Method) (h : Headers)
    (ha : h.secFetchSite = .absent) : violatesBasic m h .absent = false := by
  simp [violatesBasic, ha]

/-- And a native client authenticated by any header credential passes the
whole guard. -/
theorem native_header_client_passes_guard (m : Method) (h : Headers)
    (ha : h.secFetchSite = .absent)
    (hh : extractToken h = .authorization ∨ extractToken h = .apiKey) :
    guard m h .absent = false := by
  simp [guard, header_credential_never_refused m h hh,
    native_client_never_refused_by_basic m h ha]

/-- A same-origin browser request is never refused by the `Basic` rule:
stamped `same-origin` (whatever its `Origin`, which is `null` from a page with
`Referrer-Policy: no-referrer`), or stamped `none` or unstamped with an
`Origin` that is absent or its own. -/
theorem same_origin_browser_passes_basic (m : Method) (h : Headers) (o : OriginClass)
    (hs : h.secFetchSite = .sameOrigin ∨
      ((h.secFetchSite = .absent ∨ h.secFetchSite = .none_) ∧ o ≠ .foreign)) :
    violatesBasic m h o = false := by
  rcases hs with hs | ⟨ha, ho⟩
  · simp [violatesBasic, declaresSameOrigin, hs]
  · rcases ha with ha | ha <;> simp [violatesBasic, ha, ho]

/-- Reads are never refused by the `Basic` rule. -/
theorem basic_safe_methods_pass (m : Method) (h : Headers) (o : OriginClass)
    (hm : isStateChanging m = false) : violatesBasic m h o = false := by
  simp [violatesBasic, hm]

/-- Only a `Basic` credential is in scope: Bearer, Token, ApiKey, scheme-less
and `X-API-Key` credentials are only ever sent by code that holds them. -/
theorem basic_rule_only_basic (m : Method) (h : Headers) (o : OriginClass)
    (hb : credentialIsBasic h = false) : violatesBasic m h o = false := by
  simp [violatesBasic, hb]

/-- `Sec-Fetch-Mode` and `Accept` are not read (Node's `fetch` sends
`Sec-Fetch-Mode: cors`; Java's `HttpURLConnection` sends `Accept: text/html`
by default). -/
theorem basic_browser_signals_irrelevant (m : Method) (h : Headers) (o : OriginClass)
    (mode html : Bool) :
    violatesBasic m { h with secFetchMode := mode, acceptHtml := html } o = violatesBasic m h o := by
  rfl

/-- Every cross-site or same-site stamped mutation riding either ambient
credential, the cookie or a cached `Basic` credential, without a proof, is
refused by `csrf_guard`. -/
theorem guard_refuses_foreign_ambient_mutation (m : Method) (h : Headers) (o : OriginClass)
    (hm : isStateChanging m = true)
    (hs : h.secFetchSite = .crossSite ∨ h.secFetchSite = .sameSite)
    (hamb : (extractToken h = .cookie ∧ h.xRequestedWith = false) ∨ credentialIsBasic h = true) :
    guard m h o = true := by
  have hp : h.secFetchSite ≠ .absent := by rcases hs with hs | hs <;> simp [hs]
  have hn := crossSite_not_same_origin h hs
  rcases hamb with ⟨hc, hx⟩ | hb
  · simp [guard, foreign_stamp_refuses_every_mutation m h hm hp hc hx hn]
  · simp [guard, basic_foreign_stamp_refused m h o hm hb hp hn]

/-- The advisory's request: a cross-site multipart form `POST` the browser
authenticated with the `Basic` credential `a` it cached (no cookie: the
`SameSite=Strict` cookie is not sent cross-site). -/
def crossSiteBasicForm (a : String) : Headers :=
  { authorization := .text a, xApiKey := .absent, sessionCookie := false,
    secFetchMode := true, secFetchSite := .crossSite, acceptHtml := true,
    xRequestedWith := false, contentType := .multipart }

/-- Its plain-HTTP variant: no Fetch Metadata (the attacker's `Origin` is the
`OriginClass` argument). -/
def plainHttpBasicForm (a : String) : Headers :=
  { crossSiteBasicForm a with secFetchSite := .absent, secFetchMode := false }

/-- `twine upload`: the same request, sent by a native client. -/
def twineUpload (a : String) : Headers :=
  { plainHttpBasicForm a with acceptHtml := false }

theorem basic_of_fromAuthHeader (h : Headers) (a : String) (hh : h.authorization = .text a)
    (ha : fromAuthHeader a = .basic) : credentialIsBasic h = true := by
  simp [credentialIsBasic, hh, Hdr.str?, ha]

/-- The cookie rule lets the advisory's request through: a header credential
authenticates it. -/
theorem crossSiteBasicForm_passes_cookie_rule (a : String) (ha : fromAuthHeader a = .basic) :
    violates .post (crossSiteBasicForm a) = false :=
  basic_never_cookie_refused _ _ (basic_of_fromAuthHeader _ a rfl ha)

theorem crossSiteBasicForm_refused (a : String) (ha : fromAuthHeader a = .basic) (o : OriginClass) :
    guard .post (crossSiteBasicForm a) o = true := by
  simp [guard, basic_foreign_stamp_refused .post (crossSiteBasicForm a) o rfl
    (basic_of_fromAuthHeader _ a rfl ha) (by simp [crossSiteBasicForm])
    (by simp [crossSiteBasicForm, declaresSameOrigin])]

theorem plainHttpBasicForm_refused (a : String) (ha : fromAuthHeader a = .basic) :
    guard .post (plainHttpBasicForm a) .foreign = true := by
  simp [guard, basic_foreign_origin_refused .post (plainHttpBasicForm a) rfl
    (basic_of_fromAuthHeader _ a rfl ha) rfl]

theorem twineUpload_passes (a : String) (ha : fromAuthHeader a = .basic) :
    guard .post (twineUpload a) .absent = false := by
  simp [guard, basic_never_cookie_refused .post (twineUpload a)
    (basic_of_fromAuthHeader _ a rfl ha), native_client_never_refused_by_basic .post
    (twineUpload a) rfl]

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
