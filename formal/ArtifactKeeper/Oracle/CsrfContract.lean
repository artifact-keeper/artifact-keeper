import ArtifactKeeper.Auth.CsrfContract

/-!
Wire codec and case enumeration for the `Auth.CsrfContract` oracle. No model
logic lives here: `answer` parses a line, calls the model, prints the result.
Every committed vector is the model's own answer.

  safelisted <ct>                                   =>  yes | no      (`contentTypeSafelisted`)
  proof <site>                                      =>  yes | no      (`declaresSameOrigin`)
  source <auth> <key> <cookie>                      =>  authorization | apiKey | cookie | none
                                                                       (`extractToken`)
  violates <method> <auth> <key> <cookie> <site> <xrw> <ct>
                                                    =>  refuse | pass (`violates`)
  basic <method> <auth> <site> <origin>             =>  refuse | pass (`violatesBasic`)

  method  get | head | post | put | patch | delete | options
  auth    - (absent) | opaque | bearer | token | apikey | basic | bare | spaced | empty
  key     - (absent) | opaque | text | empty
  cookie  0 | 1   (an `ak_access_token` cookie)
  site    - (absent) | opaque | same-origin | none | same-site | cross-site | other
  xrw     0 | 1   (`X-Requested-With` present)
  ct      - (absent) | repeated | opaque | unparseable | form | multipart | text | other
  origin  - (absent) | same | foreign   (against `Host: ak.test`)

The Rust test maps each token to the concrete header values it stands for
(`bearer` is `Bearer t`, `spaced` is a value with a space and no known scheme,
`ct other` covers `application/json`, `text/html`, ...).
-/
namespace ArtifactKeeper.Oracle.CsrfContract
open ArtifactKeeper.Auth.CsrfContract

def parseMethod : String → Option Method
  | "get" => some .get | "head" => some .head | "post" => some .post | "put" => some .put
  | "patch" => some .patch | "delete" => some .delete | "options" => some .options
  | _ => none

/-- The concrete `Authorization` string each token stands for. -/
def authHdr : String → Option Hdr
  | "-" => some .absent | "opaque" => some .opaque
  | "bearer" => some (.text "Bearer t") | "token" => some (.text "Token t")
  | "apikey" => some (.text "ApiKey k") | "basic" => some (.text "Basic dTpw")
  | "bare" => some (.text "rawtoken") | "spaced" => some (.text "two words")
  | "empty" => some (.text "")
  | _ => none

def keyHdr : String → Option Hdr
  | "-" => some .absent | "opaque" => some .opaque
  | "text" => some (.text "k") | "empty" => some (.text "")
  | _ => none

def parseBool : String → Option Bool
  | "0" => some false | "1" => some true | _ => none

def parseSite : String → Option Site
  | "-" => some .absent | "opaque" => some .opaque | "same-origin" => some .sameOrigin
  | "none" => some .none_ | "same-site" => some .sameSite | "cross-site" => some .crossSite
  | "other" => some .other | _ => none

def parseCt : String → Option ContentType
  | "-" => some .absent | "repeated" => some .repeated | "opaque" => some .opaque
  | "unparseable" => some .unparseable | "form" => some .formUrlencoded
  | "multipart" => some .multipart | "text" => some .textPlain | "other" => some .other
  | _ => none

def parseOrigin : String → Option OriginClass
  | "-" => some .absent | "same" => some .same | "foreign" => some .foreign | _ => none

def fmtSource : Source → String
  | .authorization => "authorization" | .apiKey => "apiKey" | .cookie => "cookie"
  | .none => "none"

def yesNo (b : Bool) : String := if b then "yes" else "no"

/-- Headers carrying only the fields the line names; the browser signals the
contract does not read (`browser_signals_irrelevant`) are left off. -/
def mkHeaders (a k : Hdr) (c : Bool) (s : Site) (x : Bool) (ct : ContentType) : Headers :=
  { authorization := a, xApiKey := k, sessionCookie := c, secFetchMode := false,
    secFetchSite := s, acceptHtml := false, xRequestedWith := x, contentType := ct }

/-- One input line ↦ the model's answer. -/
def answer : List String → String
  | ["safelisted", ct] =>
    match parseCt ct with
    | some ct => yesNo (contentTypeSafelisted ct)
    | none => "BADARGS"
  | ["proof", s] =>
    match parseSite s with
    | some s => yesNo (declaresSameOrigin (mkHeaders .absent .absent false s false .absent))
    | none => "BADARGS"
  | ["source", a, k, c] =>
    match authHdr a, keyHdr k, parseBool c with
    | some a, some k, some c => fmtSource (extractToken (mkHeaders a k c .absent false .absent))
    | _, _, _ => "BADARGS"
  | ["violates", m, a, k, c, s, x, ct] =>
    match parseMethod m, authHdr a, keyHdr k, parseBool c, parseSite s, parseBool x, parseCt ct with
    | some m, some a, some k, some c, some s, some x, some ct =>
      if violates m (mkHeaders a k c s x ct) then "refuse" else "pass"
    | _, _, _, _, _, _, _ => "BADARGS"
  | ["basic", m, a, s, o] =>
    match parseMethod m, authHdr a, parseSite s, parseOrigin o with
    | some m, some a, some s, some o =>
      if violatesBasic m (mkHeaders a .absent false s false .absent) o then "refuse" else "pass"
    | _, _, _, _ => "BADARGS"
  | _ => "BADARGS"

def methods : List String := ["get", "head", "post", "put", "patch", "delete", "options"]
def auths : List String :=
  ["-", "opaque", "bearer", "token", "apikey", "basic", "bare", "spaced", "empty"]
def keys : List String := ["-", "opaque", "text", "empty"]
def sites : List String :=
  ["-", "opaque", "same-origin", "none", "same-site", "cross-site", "other"]
def origins : List String := ["-", "same", "foreign"]
def cts : List String :=
  ["-", "repeated", "opaque", "unparseable", "form", "multipart", "text", "other"]

/-- The credential combinations `violates` is enumerated over: the cookie
alone, nothing, and the cookie beside each kind of header credential,
readable or not. Every `extractToken` outcome is reached; `source` covers the
full product. -/
def creds : List (String × String × String) :=
  [("-", "-", "1"), ("-", "-", "0"), ("bearer", "-", "1"), ("spaced", "-", "1"),
   ("opaque", "-", "1"), ("-", "text", "1"), ("-", "opaque", "1")]

/-- Every classifier row, the full credential product, `violates` over
every method, credential combination, `Sec-Fetch-Site` class, proof and
`Content-Type` class, and `violatesBasic` over every method, `Authorization`
token, `Sec-Fetch-Site` class and `Origin` class. -/
def cases : List String :=
  let safelisted := cts.map fun ct => s!"safelisted {ct}"
  let proof := sites.map fun s => s!"proof {s}"
  let source :=
    auths.flatMap fun a => keys.flatMap fun k => ["0", "1"].map fun c => s!"source {a} {k} {c}"
  let viol :=
    methods.flatMap fun m => creds.flatMap fun (a, k, c) => sites.flatMap fun s =>
      ["0", "1"].flatMap fun x => cts.map fun ct => s!"violates {m} {a} {k} {c} {s} {x} {ct}"
  let basic :=
    methods.flatMap fun m => auths.flatMap fun a => sites.flatMap fun s =>
      origins.map fun o => s!"basic {m} {a} {s} {o}"
  safelisted ++ proof ++ source ++ viol ++ basic

end ArtifactKeeper.Oracle.CsrfContract
