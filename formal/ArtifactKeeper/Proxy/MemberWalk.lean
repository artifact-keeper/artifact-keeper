/-!
# Virtual member resolution: which member's bytes go out

A model of the per-member classifiers in
`backend/src/api/handlers/proxy_helpers.rs`:

* `classify_cache_probe` and `classify_streaming_cache_probe` (a Remote
  member's Pass-1 cache-only probe),
* `classify_local_fetch_failure` and `classify_streaming_local` (a Local or
  Staging member's fetch),
* `classify_stream_upstream` and `classify_streaming_upstream` (a Remote
  member's Pass-2 fetch, as an `AppError` or as the `Response`
  `map_proxy_error` made of it),

and of the walk that combines them, `resolve_members_two_phase` (Pass 1 in
priority order up to the first `DefiniteHit`; Pass 2 over the
`NeedsUpstream` members above it, each `bounded` by the member's download
breaker and deadline unless it is the `Held` member, settled in priority
order; then the Pass-1 fallback),
as `resolve_virtual_download` (buffered) and
`resolve_virtual_download_streaming` call it.

Proved: a member whose verdict stops the walk (a Pass-1 `DefiniteHit` or
`Held`, or a Pass-2 answer that does not pass) makes every member ranked below
it irrelevant; a Local member's policy block always stops it; a Remote
member's held cache entry always stops it, whatever its breaker and deadline
(`held_remote_entry_is_terminal`); the streaming and buffered classifiers
agree on every upstream error and on every probe whose headers build.

As first written, a Remote member's Pass-1 probe that found a held cache
entry (`Conflict` / `Authorization`, #1770) was classified `NeedsUpstream`,
not terminal, on the promise that Pass 2 re-detects the hold. Pass 2 runs the
member through `bounded`, so an open download breaker (or a missed deadline)
answered `Unavailable` without fetching, the default (non-strict) walk passed
it over, and a lower-ranked member's copy was served. The counterexample is
kept (`original_held_remote_entry_is_not_terminal_with_breaker_open`) over
the classifiers as first written (`classifyCacheProbeOriginal`,
`classifyStreamingCacheProbeOriginal`); they never answer `Held`, so the walk
below is the walk as first written for them. The probe now answers `Held`:
Pass 1 stops there and the member is the last Pass-2 candidate, so its own
answer surfaces, never a lower member's copy. A held member's Pass-2 answer
is its own cache's refusal, so it is asked without its breaker or the
deadline (`boundedFor`): an outage of the member answers the hold, not
`Unavailable` (`original_held_remote_entry_answers_unavailable_with_breaker_open`
is the counterexample with every candidate `bounded`;
`held_remote_entry_is_terminal_with_breaker_open` the fixed rule).

Paired Rust test: `held_cache_entry_is_terminal_behind_an_open_breaker_formal`
in `backend/src/api/handlers/proxy_helpers.rs`.

Not modelled: what the probes and fetches check inside (the quarantine gate,
scan and age gate run in `ProxyService` and `local_fetch`); the presigned
redirect fast paths (a Pass-1 hit); the concurrency of Pass 2, whose
outcome is settled in priority order and so equals the sequential walk here.
-/

namespace ArtifactKeeper.Proxy.MemberWalk

universe u

/-- `MemberCacheClass`. -/
inductive Class where
  | definiteHit | definiteMiss | needsUpstream | held
  deriving DecidableEq, Repr

/-- `MemberResolveOutcome`, tagged with the member it came from. `failed` is
a member that wins with an error response and no artifact bytes (the 500 of a
header-build failure in `classify_streaming_local`). -/
inductive Out where
  | hit (m : Nat)
  | failed (m : Nat)
  | quarantine (m : Nat)
  | miss
  | unavailable
  deriving DecidableEq, Repr

/-- `MemberResolveOutcome::passes`. -/
def Out.passes : Out → Bool
  | .miss | .unavailable => true
  | _ => false

/-! ## Errors and their responses -/

/-- The `AppError` kinds a member fetch or probe can fail with. -/
inductive AppErr where
  | conflict        -- a quarantine / Package Age Policy hold (409)
  | authorization   -- a rejection (403)
  | notFound        -- upstream 404/410, negative cache
  | validation      -- a rejected path (Validation / CodedValidation)
  | upstreamAuth    -- upstream refused the Remote's credentials
  | permanent4xx    -- another upstream 4xx (BadGateway with that status)
  | retryable4xx    -- upstream 408/425/429 (BadGateway with that status)
  | upstream5xx     -- ServiceUnavailable
  | transport       -- Storage / BadGateway without a status, timeout
  | database        -- a fault on this server's side
  | quotaBudget     -- QuotaRefused: the member's own daily budget (#6400)
  deriving DecidableEq, Repr

/-- `is_quarantine_block`. -/
def isQuarantineBlock : AppErr → Bool
  | .conflict | .authorization => true
  | _ => false

/-- `classify_member_fetch_failure(e) == Unavailable`. -/
def isUnavailableErr : AppErr → Bool
  | .notFound | .validation | .upstreamAuth | .conflict | .authorization
  | .permanent4xx => false
  | _ => true

/-- The statuses the classifiers distinguish. -/
inductive Status where
  | conflict        -- 409
  | forbidden       -- 403
  | notFound        -- 404
  | badRequest      -- 400
  | retryable4xx    -- 408 / 425 / 429
  | serverError     -- 500, 502, 503, 507
  deriving DecidableEq, Repr

/-- A member's error `Response`: status, the #4323 `IntegrityFailure`
marker, the #5504 `MemberUnavailable` marker. -/
structure Resp where
  status : Status
  integrity : Bool := false
  unavailableMark : Bool := false
  deriving DecidableEq, Repr

/-- `map_proxy_error`: the status per arm, `MemberUnavailable` when
`is_member_unavailable_error`. -/
def mapProxyError (e : AppErr) : Resp :=
  let status := match e with
    | .notFound => Status.notFound
    | .validation => .badRequest
    | .conflict => .conflict
    | .authorization => .forbidden
    | .quotaBudget => .retryable4xx
    | _ => .serverError
  { status, unavailableMark := isUnavailableErr e }

/-- `is_member_policy_block_response`. -/
def isPolicyBlockResp (r : Resp) : Bool :=
  r.status == .conflict || r.status == .forbidden || r.integrity

/-- `StatusCode::is_client_error`. -/
def Status.isClientError : Status → Bool
  | .serverError => false
  | _ => true

/-- `is_transient_local_failure`. -/
def isTransientLocal (r : Resp) : Bool :=
  r.unavailableMark || !r.status.isClientError || r.status == .retryable4xx

/-! ## The classifiers -/

/-- A fetch: `Ok(_)` or `Err(x)`. -/
inductive Fetch (ε : Type) where
  | ok
  | error (x : ε)
  deriving DecidableEq, Repr

/-- What a cache-only probe returned: `Ok(Some(_))`, `Ok(None)`, `Err(e)`. -/
inductive Probe where
  | hit | none | err (e : AppErr)
  deriving DecidableEq, Repr

/-- `member_failure_outcome`. -/
def failureOutcome (e : AppErr) : Option Out :=
  if isUnavailableErr e then some .unavailable else none

/-- `classify_cache_probe` for member `m`. -/
def classifyCacheProbe (m : Nat) : Probe → Class × Option Out
  | .hit => (.definiteHit, some (.hit m))
  | .none => (.needsUpstream, none)
  | .err e =>
    if isQuarantineBlock e then (.held, none)
    else (.definiteMiss, failureOutcome e)

/-- `classify_streaming_cache_probe`; `built` is whether
`build_streaming_response_with_disposition` succeeded. -/
def classifyStreamingCacheProbe (m : Nat) (built : Bool) : Probe → Class × Option Out
  | .hit => if built then (.definiteHit, some (.hit m)) else (.needsUpstream, none)
  | .none => (.needsUpstream, none)
  | .err e =>
    if isQuarantineBlock e then (.held, none)
    else (.definiteMiss, failureOutcome e)

/-- `classify_cache_probe` as first written: a hold went to Pass 2 as an
ordinary candidate. -/
def classifyCacheProbeOriginal (m : Nat) : Probe → Class × Option Out
  | .err e => if isQuarantineBlock e then (.needsUpstream, none) else classifyCacheProbe m (.err e)
  | p => classifyCacheProbe m p

/-- `classify_streaming_cache_probe` as first written. -/
def classifyStreamingCacheProbeOriginal (m : Nat) (built : Bool) : Probe → Class × Option Out
  | .err e =>
    if isQuarantineBlock e then (.needsUpstream, none) else classifyStreamingCacheProbe m built (.err e)
  | p => classifyStreamingCacheProbe m built p

/-- `classify_local_fetch_failure`. -/
def classifyLocalFetchFailure (m : Nat) (r : Resp) : Class × Option Out :=
  if isPolicyBlockResp r then (.definiteHit, some (.quarantine m))
  else if isTransientLocal r then (.definiteMiss, some .unavailable)
  else (.definiteMiss, none)

/-- `classify_streaming_local`. -/
def classifyStreamingLocal (m : Nat) (built : Bool) : Fetch Resp → Class × Option Out
  | .ok => if built then (.definiteHit, some (.hit m)) else (.definiteHit, some (.failed m))
  | .error r => classifyLocalFetchFailure m r

/-- `classify_stream_upstream`. -/
def classifyStreamUpstream (m : Nat) : Fetch AppErr → Out
  | .ok => .hit m
  | .error e =>
    if isQuarantineBlock e then .quarantine m
    else if isUnavailableErr e then .unavailable
    else .miss

/-- `classify_streaming_upstream`. -/
def classifyStreamingUpstream (m : Nat) : Fetch Resp → Out
  | .ok => .hit m
  | .error r =>
    if isPolicyBlockResp r then .quarantine m
    else if r.unavailableMark then .unavailable
    else .miss

/-! ## The walk -/

/-- The Rust's handling of a probe's `Unavailable` in Pass 1: terminal in
strict mode, else remembered and dropped. Returns the class, the hit, and
whether the member counts as unavailable. -/
def adjust (strict : Bool) (p : Class × Option Out) : Class × Option Out × Bool :=
  match p.2 with
  | some .unavailable =>
    if strict then (.definiteHit, some .unavailable, false) else (p.1, none, true)
  | h => (p.1, h, false)

/-- Pass 1: the `NeedsUpstream` candidates above the first `DefiniteHit` or
`Held` (with their index; a `Held` member is itself the last candidate,
`upstream_candidate_indices`), the first Pass-1 hit, and `any_unavailable`. -/
def pass1 (strict : Bool) (cls : Nat → α → Class × Option Out) :
    Nat → List α → List (Nat × α) × Option Out × Bool
  | _, [] => ([], none, false)
  | i, m :: ms =>
    let a := adjust strict (cls i m)
    if a.1 = .definiteHit then ([], a.2.1, a.2.2)
    else if a.1 = .held then ([(i, m)], a.2.1, a.2.2)
    else
      let r := pass1 strict cls (i + 1) ms
      (if a.1 = .needsUpstream then (i, m) :: r.1 else r.1, a.2.1.or r.2.1, a.2.2 || r.2.2)

/-- Pass 2 settled in priority order, then `fallback(any_unavailable)`.
`up i m` is `bounded(member)`'s answer. -/
def pass2 (strict : Bool) (up : Nat → α → Out) :
    List (Nat × α) → Bool → Option Out → Option Out
  | [], u, w => w.or (if u then some .unavailable else none)
  | (i, m) :: cs, u, w =>
    match up i m with
    | .miss => pass2 strict up cs u w
    | .unavailable => if strict then some .unavailable else pass2 strict up cs true w
    | o => some o

/-- `resolve_members_two_phase`. -/
def resolve (strict : Bool) (cls : Nat → α → Class × Option Out) (up : Nat → α → Out)
    (ms : List α) : Option Out :=
  pass2 strict up (pass1 strict cls 0 ms).1 (pass1 strict cls 0 ms).2.2 (pass1 strict cls 0 ms).2.1

/-! ## A stopping member makes everything below it irrelevant -/

/-- Pass 1 over a prefix: it stopped (with its result), or it is still open
with the candidates, hit and flag collected so far. -/
inductive Pre (α : Type u) where
  | stopped (r : List (Nat × α) × Option Out × Bool)
  | going (cs : List (Nat × α)) (w : Option Out) (u : Bool)

def pre1 (strict : Bool) (cls : Nat → α → Class × Option Out) : Nat → List α → Pre α
  | _, [] => .going [] none false
  | i, m :: ms =>
    let a := adjust strict (cls i m)
    if a.1 = .definiteHit then .stopped ([], a.2.1, a.2.2)
    else if a.1 = .held then .stopped ([(i, m)], a.2.1, a.2.2)
    else
      match pre1 strict cls (i + 1) ms with
      | .stopped r =>
        .stopped (if a.1 = .needsUpstream then (i, m) :: r.1 else r.1, a.2.1.or r.2.1,
          a.2.2 || r.2.2)
      | .going cs w u =>
        .going (if a.1 = .needsUpstream then (i, m) :: cs else cs) (a.2.1.or w) (a.2.2 || u)

def combine : Pre α → List (Nat × α) × Option Out × Bool → List (Nat × α) × Option Out × Bool
  | .stopped r, _ => r
  | .going cs w u, r => (cs ++ r.1, w.or r.2.1, u || r.2.2)

theorem option_or_assoc (a b c : Option Out) : (a.or b).or c = a.or (b.or c) := by
  cases a <;> rfl

theorem pass1_append (strict : Bool) (cls : Nat → α → Class × Option Out) :
    ∀ (pre rest : List α) (i : Nat),
      pass1 strict cls i (pre ++ rest) =
        combine (pre1 strict cls i pre) (pass1 strict cls (i + pre.length) rest) := by
  intro pre
  induction pre with
  | nil => intro rest i; simp [pre1, combine]
  | cons m ms ih =>
    intro rest i
    simp only [List.cons_append, pass1, pre1]
    by_cases h : (adjust strict (cls i m)).1 = .definiteHit
    · simp [h, combine]
    · simp only [h, ite_false]
      by_cases hh : (adjust strict (cls i m)).1 = .held
      · simp [hh, combine]
      simp only [hh, ite_false]
      rw [ih rest (i + 1)]
      have hl : i + 1 + ms.length = i + (m :: ms).length := by simp; omega
      rw [hl]
      cases pre1 strict cls (i + 1) ms with
      | stopped r => simp [combine]
      | going cs w u =>
        by_cases hn : (adjust strict (cls i m)).1 = .needsUpstream <;>
          simp [combine, hn, option_or_assoc, Bool.or_assoc]

/-- Pass 2 never looks past a candidate whose answer does not pass. -/
theorem pass2_stops (strict : Bool) (up : Nat → α → Out) (k : Nat) (b : α)
    (hstop : (up k b).passes = false) :
    ∀ (cs tail : List (Nat × α)) (u u' : Bool) (w w' : Option Out),
      pass2 strict up (cs ++ (k, b) :: tail) u w = pass2 strict up (cs ++ [(k, b)]) u' w' := by
  intro cs
  induction cs with
  | nil =>
    intro tail u u' w w'
    simp only [List.nil_append, pass2]
    cases h : up k b <;> simp_all [Out.passes]
  | cons c cs ih =>
    intro tail u u' w w'
    obtain ⟨i, m⟩ := c
    simp only [List.cons_append, pass2]
    cases up i m with
    | miss => exact ih tail u u' w w'
    | unavailable =>
      cases strict
      · exact ih tail true true w w'
      · rfl
    | _ => rfl

/-- Member `b` at rank `k` stops the walk: Pass 1 stops on it, or Pass 2
would not pass it. -/
def Stops (strict : Bool) (cls : Nat → α → Class × Option Out) (up : Nat → α → Out)
    (k : Nat) (b : α) : Prop :=
  (adjust strict (cls k b)).1 = .definiteHit ∨
    (adjust strict (cls k b)).1 = .held ∨
    ((adjust strict (cls k b)).1 = .needsUpstream ∧ (up k b).passes = false)

/-- Terminal: once a member stops the walk, the members ranked below it do
not change the answer. -/
theorem below_a_stop_is_irrelevant (strict : Bool) (cls : Nat → α → Class × Option Out)
    (up : Nat → α → Out) (pre post : List α) (b : α)
    (h : Stops strict cls up pre.length b) :
    resolve strict cls up (pre ++ b :: post) = resolve strict cls up (pre ++ [b]) := by
  unfold resolve
  rw [pass1_append strict cls pre (b :: post) 0, pass1_append strict cls pre [b] 0]
  simp only [Nat.zero_add]
  cases hp : pre1 strict cls 0 pre with
  | stopped r => simp [combine]
  | going cs w u =>
    rcases h with hd | hh | ⟨hn, hu⟩
    · simp [pass1, hd, combine]
    · have hne : ¬ (Class.held = Class.definiteHit) := by decide
      simp [pass1, hh, combine, hne]
    · have hne : ¬ (Class.needsUpstream = Class.definiteHit) := by decide
      have hne' : ¬ (Class.needsUpstream = Class.held) := by decide
      simp only [pass1, hn, combine, hne, hne', reduceIte]
      exact pass2_stops strict up _ b hu cs _ _ _ _ _

/-! ## The two resolvers -/

/-- One virtual member as the walk meets it. -/
inductive Kind where
  /-- Local / Staging: `local_fetch`'s answer. -/
  | hosted (fetched : Fetch Resp)
  /-- Remote: the Pass-1 cache probe, and the Pass-2 fetch. -/
  | remote (probe : Probe) (fetch : Fetch AppErr)
  /-- `VirtualMemberFetchStrategy::Skip`. -/
  | skip
  deriving DecidableEq, Repr

structure Member where
  kind : Kind
  /-- The response headers built (`build_streaming_response_with_disposition`). -/
  built : Bool := true
  /-- The download breaker admits the member (`MemberBreaker::admit`). -/
  admitted : Bool := true
  /-- The member answered inside the download deadline. -/
  inTime : Bool := true
  deriving DecidableEq, Repr

/-- `bounded`: an open breaker or a missed deadline is `Unavailable`
without the member's own answer. -/
def bounded (m : Member) (o : Out) : Out :=
  if m.admitted && m.inTime then o else .unavailable

/-- Whether a Remote's Pass-1 probe found a held entry (its class is
`Held`). -/
def heldProbe : Probe → Bool
  | .err e => isQuarantineBlock e
  | _ => false

/-- `bounded` as fixed: a `Held` member's answer is its own cache's refusal,
asked without its breaker or the deadline. -/
def boundedFor (p : Probe) (m : Member) (o : Out) : Out :=
  if heldProbe p then o else bounded m o

/-- Pass 1 of `resolve_virtual_download` (buffered; a Local hit is always a
hit). -/
def clsBuffered (i : Nat) (m : Member) : Class × Option Out :=
  match m.kind with
  | .hosted .ok => (.definiteHit, some (.hit i))
  | .hosted (.error r) => classifyLocalFetchFailure i r
  | .remote p _ => classifyCacheProbe i p
  | .skip => (.definiteMiss, none)

/-- Pass 2 of `resolve_virtual_download` (the #6214 credential refusal only
turns a miss into `Unavailable`, and is left out). -/
def upBuffered (i : Nat) (m : Member) : Out :=
  match m.kind with
  | .remote p f => boundedFor p m (classifyStreamUpstream i f)
  | _ => .miss

/-- Pass 2 of `resolve_virtual_download`, as first written: every candidate
`bounded`. -/
def upBufferedOriginal (i : Nat) (m : Member) : Out :=
  match m.kind with
  | .remote _ f => bounded m (classifyStreamUpstream i f)
  | _ => .miss

/-- Pass 1 of `resolve_virtual_download_streaming`. -/
def clsStreaming (i : Nat) (m : Member) : Class × Option Out :=
  match m.kind with
  | .hosted f => classifyStreamingLocal i m.built f
  | .remote p _ => classifyStreamingCacheProbe i m.built p
  | .skip => (.definiteMiss, none)

/-- Pass 1 of `resolve_virtual_download`, as first written. -/
def clsBufferedOriginal (i : Nat) (m : Member) : Class × Option Out :=
  match m.kind with
  | .remote p _ => classifyCacheProbeOriginal i p
  | _ => clsBuffered i m

/-- Pass 1 of `resolve_virtual_download_streaming`, as first written. -/
def clsStreamingOriginal (i : Nat) (m : Member) : Class × Option Out :=
  match m.kind with
  | .remote p _ => classifyStreamingCacheProbeOriginal i m.built p
  | _ => clsStreaming i m

/-- Pass 2 of `resolve_virtual_download_streaming`: the fetch as
`map_proxy_error` renders it. -/
def upStreaming (i : Nat) (m : Member) : Out :=
  match m.kind with
  | .remote p f =>
    boundedFor p m (classifyStreamingUpstream i (match f with
      | .ok => .ok
      | .error e => .error (mapProxyError e)))
  | _ => .miss

/-- Pass 2 of `resolve_virtual_download_streaming`, as first written. -/
def upStreamingOriginal (i : Nat) (m : Member) : Out :=
  match m.kind with
  | .remote _ f =>
    bounded m (classifyStreamingUpstream i (match f with
      | .ok => .ok
      | .error e => .error (mapProxyError e)))
  | _ => .miss

/-! ## Streaming and buffered agree -/

/-- The two upstream classifiers agree on every fetch. -/
theorem stream_upstream_classifiers_agree (i : Nat) (f : Fetch AppErr) :
    classifyStreamUpstream i f =
      classifyStreamingUpstream i (match f with
        | .ok => .ok
        | .error e => .error (mapProxyError e)) := by
  cases f with
  | ok => rfl
  | error e => cases e <;> rfl

/-- The two cache-probe classifiers agree whenever the headers build. -/
theorem cache_probe_classifiers_agree (i : Nat) (p : Probe) :
    classifyCacheProbe i p = classifyStreamingCacheProbe i true p := by
  cases p <;> rfl

/-- So the two resolvers' Pass 1 and Pass 2 agree member by member when every
member's headers build. -/
theorem resolvers_agree_member (i : Nat) (m : Member) (hb : m.built = true) :
    clsBuffered i m = clsStreaming i m ∧ upBuffered i m = upStreaming i m := by
  obtain ⟨k, built, adm, t⟩ := m
  simp only at hb
  subst hb
  cases k with
  | hosted f => cases f <;> simp [clsBuffered, clsStreaming, classifyStreamingLocal, upBuffered,
      upStreaming]
  | remote p f =>
    refine ⟨cache_probe_classifiers_agree i p, ?_⟩
    simp only [upBuffered, upStreaming]
    rw [stream_upstream_classifiers_agree]
  | skip => exact ⟨rfl, rfl⟩

/-- Recorded: a header-build failure is where they part. A streaming cache
hit whose headers fail goes back to upstream; the buffered resolver serves the
hit. Neither hands out ungated bytes. -/
theorem header_build_failure_differs :
    clsBuffered 0 { kind := .remote .hit .ok, built := false } ≠
      clsStreaming 0 { kind := .remote .hit .ok, built := false } := by
  decide

/-! ## Policy blocks -/

/-- A Local member's policy block (409, 403, or the #4323 integrity 502)
stops both walks, in either mode. -/
theorem hosted_policy_block_is_terminal (strict : Bool) (pre post : List Member) (r : Resp)
    (hr : isPolicyBlockResp r = true) (b : Member) (hb : b.kind = .hosted (.error r)) :
    resolve strict clsBuffered upBuffered (pre ++ b :: post) =
        resolve strict clsBuffered upBuffered (pre ++ [b]) ∧
      resolve strict clsStreaming upStreaming (pre ++ b :: post) =
        resolve strict clsStreaming upStreaming (pre ++ [b]) := by
  constructor
  · apply below_a_stop_is_irrelevant
    left
    simp [clsBuffered, hb, classifyLocalFetchFailure, hr, adjust]
  · apply below_a_stop_is_irrelevant
    left
    simp [clsStreaming, hb, classifyStreamingLocal, classifyLocalFetchFailure, hr, adjust]

/-- A Remote member whose Pass-1 probe found a held entry stops both walks,
in either mode, whatever its download breaker, deadline and Pass-2 fetch. -/
theorem held_remote_entry_is_terminal (strict : Bool) (pre post : List Member)
    (e : AppErr) (he : isQuarantineBlock e = true) (f : Fetch AppErr)
    (b : Member) (hb : b.kind = .remote (.err e) f) :
    resolve strict clsBuffered upBuffered (pre ++ b :: post) =
        resolve strict clsBuffered upBuffered (pre ++ [b]) ∧
      resolve strict clsStreaming upStreaming (pre ++ b :: post) =
        resolve strict clsStreaming upStreaming (pre ++ [b]) := by
  constructor
  · apply below_a_stop_is_irrelevant
    right; left
    simp [clsBuffered, hb, classifyCacheProbe, he, adjust]
  · apply below_a_stop_is_irrelevant
    right; left
    simp [clsStreaming, hb, classifyStreamingCacheProbe, he, adjust]

/-! ## An open breaker and a held entry -/

/-- Rank 0: a Remote whose cache holds the artifact under a quarantine hold;
its upstream has been failing, so its download breaker is open. -/
def heldBehindOpenBreaker : Member :=
  { kind := .remote (.err .conflict) (.error .conflict), admitted := false }

/-- Rank 1: a Local (or any lower) member that holds the same coordinate. -/
def lowerCopy : Member := { kind := .hosted .ok }

/-- Counterexample, as first written: the default (non-strict) walk serves
rank 1's bytes, in both resolvers; with the breaker closed the same walk
answers rank 0's 409. -/
theorem original_held_remote_entry_is_not_terminal_with_breaker_open :
    resolve false clsBufferedOriginal upBufferedOriginal [heldBehindOpenBreaker, lowerCopy] =
      some (.hit 1) ∧
    resolve false clsStreamingOriginal upStreamingOriginal [heldBehindOpenBreaker, lowerCopy] =
      some (.hit 1) ∧
    resolve false clsBufferedOriginal upBufferedOriginal
        [{ heldBehindOpenBreaker with admitted := true }, lowerCopy] = some (.quarantine 0) ∧
    resolve false clsStreamingOriginal upStreamingOriginal
        [{ heldBehindOpenBreaker with admitted := true }, lowerCopy] = some (.quarantine 0) := by
  decide

/-- Counterexample, as first written: the same with the breaker closed but
the member over its download deadline. -/
theorem original_held_remote_entry_is_not_terminal_past_deadline :
    resolve false clsBufferedOriginal upBufferedOriginal
      [{ heldBehindOpenBreaker with admitted := true, inTime := false }, lowerCopy] =
        some (.hit 1) := by
  decide

/-- Counterexample, with the hold terminal in Pass 1 but the held member
still `bounded` in Pass 2 (the first fix): an outage of the member answers
`Unavailable` (503), not its hold. -/
theorem original_held_remote_entry_answers_unavailable_with_breaker_open :
    resolve false clsBuffered upBufferedOriginal [heldBehindOpenBreaker, lowerCopy] =
      some .unavailable ∧
    resolve false clsStreaming upStreamingOriginal [heldBehindOpenBreaker, lowerCopy] =
      some .unavailable := by
  decide

/-- With the hold terminal, and the held member asked without its breaker
or the deadline, the default walk answers rank 0's 409 whether the breaker
is open or closed; rank 1's copy is never served, in either resolver. -/
theorem held_remote_entry_is_terminal_with_breaker_open :
    resolve false clsBuffered upBuffered [heldBehindOpenBreaker, lowerCopy] =
      some (.quarantine 0) ∧
    resolve false clsStreaming upStreaming [heldBehindOpenBreaker, lowerCopy] =
      some (.quarantine 0) ∧
    resolve false clsBuffered upBuffered
        [{ heldBehindOpenBreaker with admitted := true }, lowerCopy] = some (.quarantine 0) ∧
    resolve false clsStreaming upStreaming
        [{ heldBehindOpenBreaker with admitted := true }, lowerCopy] = some (.quarantine 0) := by
  decide

/-- And past the deadline. -/
theorem held_remote_entry_is_terminal_past_deadline :
    resolve false clsBuffered upBuffered
        [{ heldBehindOpenBreaker with admitted := true, inTime := false }, lowerCopy] =
      some (.quarantine 0) ∧
    resolve false clsStreaming upStreaming
        [{ heldBehindOpenBreaker with admitted := true, inTime := false }, lowerCopy] =
      some (.quarantine 0) := by
  decide

/-- The held member's answer, whatever its breaker and deadline, is its own
Pass-2 answer. -/
theorem held_member_is_not_bounded (i : Nat) (m : Member) (e : AppErr) (f : Fetch AppErr)
    (he : isQuarantineBlock e = true) (hk : m.kind = .remote (.err e) f) :
    upBuffered i m = classifyStreamUpstream i f := by
  simp [upBuffered, hk, boundedFor, heldProbe, he]

/-- Strict mode (`member_fallback = strict`) never served rank 1's copy: as
first written the unavailable member ended the walk; now the hold answers. -/
theorem strict_walk_keeps_held_entry_blocked :
    resolve true clsBufferedOriginal upBufferedOriginal [heldBehindOpenBreaker, lowerCopy] =
      some .unavailable ∧
    resolve true clsBuffered upBuffered [heldBehindOpenBreaker, lowerCopy] =
      some (.quarantine 0) := by
  decide

end ArtifactKeeper.Proxy.MemberWalk
