------------------------- MODULE ReplicaReadRouting -------------------------
(***************************************************************************)
(* DESIGN-PHASE MODEL. No code implements this protocol. It is a candidate *)
(* from #6982 ("Read routing to a replica"), written to find out which     *)
(* guards a safe design needs before anyone builds it. The other models in *)
(* this directory mirror code as built; this one mirrors a proposal, and   *)
(* its counterexamples are arguments about a design, not bugs.             *)
(*                                                                         *)
(* Design under test: a GET or HEAD that writes nothing is answered from   *)
(* an asynchronously replicated PostgreSQL standby; everything else goes   *)
(* to the primary. A standby has applied some prefix of the primary's      *)
(* commit log and lags it by an arbitrary amount.                          *)
(*                                                                         *)
(* Three facts are tracked, each written once on the primary:              *)
(*   "publish"  one artifact goes absent -> present                        *)
(*   "revoke"   one credential goes valid -> revoked                       *)
(*   "hold"     a quarantine hold is placed on that artifact               *)
(* A request is one download of the artifact presenting the credential. It *)
(* makes three reads, each routed on its own:                              *)
(*   Auth    the credential-change watermark                               *)
(*   Lookup  the artifact row                                              *)
(*   Gate    the quarantine fields                                         *)
(*                                                                         *)
(* Existing Rust the reads correspond to (backend/src, production code):   *)
(*   Auth    auth_middleware (api/middleware/auth.rs:1310) calls           *)
(*           validate_access_token_async, which reads the watermark with   *)
(*           is_token_invalidated_replica_safe (services/auth_service.rs   *)
(*           :1054, fetch_credential_change_watermark :907); the gRPC      *)
(*           plane makes the same read in AuthInterceptor::intercept       *)
(*           (grpc/auth_interceptor.rs:114). Both take the one PgPool.     *)
(*   Gate    enforce_download_gate (services/quarantine_service.rs:1289)   *)
(*           reads quarantine_status / quarantine_until and decides with   *)
(*           download_gate (:329); check_download_allowed (:294) decides   *)
(*           from fields the caller's artifact lookup already selected     *)
(*           (api/handlers/proxy_helpers.rs:7921). So on several paths     *)
(*           Lookup and Gate are ONE row read: "gateOnPrimary" then means  *)
(*           the download path's artifact lookup goes to the primary.      *)
(*   Router  api/middleware/db_read_retry.rs already decides "this request *)
(*           wrote nothing": GET or HEAD, no body, and WriteObserver saw   *)
(*           no statement other than a plain read. It decides that AFTER   *)
(*           the request ran; a router has to decide before each read.     *)
(*                                                                         *)
(* Left out: the 5 s in-process watermark cache                            *)
(* (CREDENTIAL_DB_CACHE_TTL_SECS), which already lets a peer backend       *)
(* replica accept a revoked token for up to 5 s today, so NoRevokedAccept  *)
(* as stated here is stricter than the code as built; the model shows what *)
(* a standby adds on top (unbounded lag instead of 5 s). Also left out:    *)
(* releasing a hold, quarantine_until expiry, scan-policy gates,           *)
(* un-publishing, failover and timeline changes, a standby that is down    *)
(* (fallback to the primary behaves as a standby with zero lag, which a    *)
(* second standby covers), the revoker or holder reading back its own      *)
(* write (the admin session issues no reads), and how a session position   *)
(* would be carried: pip, npm, mvn and docker send no cookie or LSN token, *)
(* so "session" can only mean something the server keys by credential and  *)
(* shares between backend replicas.                                        *)
(*                                                                         *)
(* Fixes (candidate guards):                                               *)
(*   "authOnPrimary" the Auth read always goes to the primary              *)
(*   "gateOnPrimary" the Gate read always goes to the primary              *)
(*   "stickyLsn"     a session carries the commit position of its last     *)
(*                   acknowledged write; a standby serves it only once it  *)
(*                   has applied that position                             *)
(*   "stickySeen"    a session also carries the highest position any of    *)
(*                   its reads was answered at                             *)
(*   "repoLsn"       the router keeps, per repository, the commit position *)
(*                   of the last acknowledged write to it (publish and     *)
(*                   hold here; a revoke is not a repository write) and    *)
(*                   uses a standby only once it has applied that position *)
(*   "syncApply"     revoke and hold are acknowledged only once every      *)
(*                   standby has applied them (synchronous_commit =        *)
(*                   remote_apply for those transactions, or the handler   *)
(*                   waits for the replay position)                        *)
(*                                                                         *)
(* AuthCache = TRUE adds the process-local cache of a positive auth        *)
(* decision that exists today: the API-token validation cache of           *)
(* services/auth_service.rs (5-minute TTL), whose entries are dropped when *)
(* a trigger's pg_notify reaches the listener of                           *)
(* services/cache_invalidation.rs (apply_invalidation_event :232) and      *)
(* which is_user_api_tokens_invalidated_after (auth_service.rs:1536)       *)
(* guards with `cached_at <= invalidated_at`. That guard compares WHEN an  *)
(* entry was cached, not WHAT snapshot it was read from: a refill made     *)
(* after the eviction from a standby that has not applied the revoke is    *)
(* cached as valid, with a cached_at later than invalidated_at, and lives  *)
(* a full TTL. One entry, one eviction; Notify is delivered at any time    *)
(* after the revoke commits, and the entry can expire at any time.         *)
(***************************************************************************)
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS Clients,     \* sessions that issue downloads, e.g. {c1, c2}
          Publisher,   \* the client whose session publishes the artifact
          Replicas,    \* standbys, e.g. {s1} or {s1, s2}
          MaxReads,    \* downloads per client
          AuthCache,   \* TRUE: a positive Auth answer is cached in process
          Fixes

ASSUME Publisher \in Clients

VARIABLES
    log,      \* the primary's commit log: a sequence of Ops
    applied,  \* [Replicas -> 0..Len(log)] the prefix each standby has applied
    wr,       \* [Ops -> "idle" | "committed" | "acked"]
    sess,     \* [Clients -> Nat] the position a session insists on
    req,      \* [Clients -> the download in flight]
    nreads,   \* [Clients -> downloads started]
    seen,     \* [Clients -> BOOLEAN] a lookup of this client found the artifact
    repoLsn,  \* "repoLsn": position of the last acknowledged repository write
    cache,    \* [st |-> "none" | "valid", pos |-> the snapshot it was read at]
    invalPos  \* position of the revoke whose eviction this process applied

vars == <<log, applied, wr, sess, req, nreads, seen, repoLsn, cache, invalPos>>

Ops == {"publish", "revoke", "hold"}
Fix(f) == f \in Fixes
Max(a, b) == IF a >= b THEN a ELSE b

Pos(op) == CHOOSE i \in 1..Len(log) : log[i] = op
Has(op, p) == \E i \in 1..p : log[i] = op      \* op is in the first p commits

NoCache == [st |-> "none", pos |-> 0]
NoReq == [pc |-> "idle", sPub |-> FALSE, sAny |-> FALSE, sRev |-> FALSE,
          sHeld |-> FALSE, sEvict |-> FALSE, authed |-> FALSE, found |-> "unk",
          viaRep |-> FALSE, res |-> "none"]

Init ==
    /\ log = <<>>
    /\ applied = [r \in Replicas |-> 0]
    /\ wr = [op \in Ops |-> "idle"]
    /\ sess = [c \in Clients |-> 0]
    /\ req = [c \in Clients |-> NoReq]
    /\ nreads = [c \in Clients |-> 0]
    /\ seen = [c \in Clients |-> FALSE]
    /\ repoLsn = 0
    /\ cache = NoCache
    /\ invalPos = 0

(* ------------------------------ writes --------------------------------- *)

\* A write commits on the primary. A hold is placed on an artifact that
\* exists. Revoke and hold belong to an admin session that issues no reads.
Commit(op) ==
    /\ wr[op] = "idle"
    /\ op = "hold" => Has("publish", Len(log))
    /\ log' = Append(log, op)
    /\ wr' = [wr EXCEPT ![op] = "committed"]
    /\ UNCHANGED <<applied, sess, req, nreads, seen, repoLsn, cache, invalPos>>

\* The writer gets its response. With "stickyLsn" the publisher's session
\* now carries the publish position.
Ack(op) ==
    /\ wr[op] = "committed"
    /\ (Fix("syncApply") /\ op \in {"revoke", "hold"})
          => \A r \in Replicas : applied[r] >= Pos(op)
    /\ wr' = [wr EXCEPT ![op] = "acked"]
    /\ sess' = IF op = "publish" /\ Fix("stickyLsn")
                 THEN [sess EXCEPT ![Publisher] = Max(@, Pos(op))]
                 ELSE sess
    /\ repoLsn' = IF op \in {"publish", "hold"} /\ Fix("repoLsn")
                    THEN Max(repoLsn, Pos(op)) ELSE repoLsn
    /\ UNCHANGED <<log, applied, req, nreads, seen, cache, invalPos>>

\* A standby applies the next commit, in order.
Apply(r) ==
    /\ applied[r] < Len(log)
    /\ applied' = [applied EXCEPT ![r] = @ + 1]
    /\ UNCHANGED <<log, wr, sess, req, nreads, seen, repoLsn, cache, invalPos>>

\* The revoke's NOTIFY reaches this process: the cached decision is dropped.
Notify ==
    /\ AuthCache /\ wr["revoke"] # "idle" /\ invalPos = 0
    /\ invalPos' = Pos("revoke")
    /\ cache' = NoCache
    /\ UNCHANGED <<log, applied, wr, sess, req, nreads, seen, repoLsn>>

\* The cached decision reaches its TTL.
CacheExpire ==
    /\ cache.st = "valid"
    /\ cache' = NoCache
    /\ UNCHANGED <<log, applied, wr, sess, req, nreads, seen, repoLsn, invalPos>>

(* ------------------------------ router --------------------------------- *)

Pinned(kind) == \/ kind = "auth" /\ Fix("authOnPrimary")
                \/ kind = "gate" /\ Fix("gateOnPrimary")
Sticky == Fix("stickyLsn") \/ Fix("stickySeen")

\* The standbys the router may send this read to. It uses one whenever one
\* qualifies, and the primary only when none does.
Eligible(c, kind) ==
    IF Pinned(kind) THEN {}
    ELSE {r \in Replicas : /\ Sticky => applied[r] >= sess[c]
                           /\ Fix("repoLsn") => applied[r] >= repoLsn}

\* The positions the read can be answered at.
Answers(c, kind) ==
    IF Eligible(c, kind) = {}
      THEN {[p |-> Len(log), rep |-> FALSE]}
      ELSE {[p |-> applied[r], rep |-> TRUE] : r \in Eligible(c, kind)}

Saw(c, a) == IF Fix("stickySeen") THEN [sess EXCEPT ![c] = Max(@, a.p)] ELSE sess

(* ----------------------------- a download ------------------------------ *)

\* The request arrives. It remembers which writes had been acknowledged.
Start(c) ==
    /\ req[c].pc \in {"idle", "done"}
    /\ nreads[c] < MaxReads
    /\ nreads' = [nreads EXCEPT ![c] = @ + 1]
    /\ req' = [req EXCEPT ![c] =
                 [NoReq EXCEPT !.pc = "auth",
                               !.sPub = (c = Publisher /\ wr["publish"] = "acked"),
                               !.sAny = (wr["publish"] = "acked"),
                               !.sRev = (wr["revoke"] = "acked"),
                               !.sHeld = (wr["hold"] = "acked"),
                               !.sEvict = (wr["revoke"] = "acked" /\ invalPos > 0)]]
    /\ UNCHANGED <<log, applied, wr, sess, seen, repoLsn, cache, invalPos>>

\* A cached decision answers without a read; otherwise the watermark is
\* read through the router, and a "valid" answer is cached with AuthCache.
Auth(c) ==
    /\ req[c].pc = "auth"
    /\ IF AuthCache /\ cache.st = "valid"
         THEN /\ req' = [req EXCEPT ![c] = [@ EXCEPT !.pc = "lookup", !.authed = TRUE]]
              /\ UNCHANGED <<sess, cache>>
         ELSE \E a \in Answers(c, "auth") :
                /\ req' = [req EXCEPT ![c] =
                             IF Has("revoke", a.p)
                               THEN [@ EXCEPT !.pc = "done", !.res = "401"]
                               ELSE [@ EXCEPT !.pc = "lookup", !.authed = TRUE]]
                /\ cache' = IF AuthCache /\ ~Has("revoke", a.p)
                              THEN [st |-> "valid", pos |-> a.p] ELSE cache
                /\ sess' = Saw(c, a)
    /\ UNCHANGED <<log, applied, wr, nreads, seen, repoLsn, invalPos>>

Lookup(c) ==
    /\ req[c].pc = "lookup"
    /\ \E a \in Answers(c, "lookup") :
         /\ IF Has("publish", a.p)
              THEN /\ req' = [req EXCEPT ![c] = [@ EXCEPT !.pc = "gate",
                                 !.found = "yes", !.viaRep = a.rep]]
                   /\ seen' = [seen EXCEPT ![c] = TRUE]
              ELSE /\ req' = [req EXCEPT ![c] = [@ EXCEPT !.pc = "done",
                                 !.found = "no", !.res = "404"]]
                   /\ UNCHANGED seen
         /\ sess' = Saw(c, a)
    /\ UNCHANGED <<log, applied, wr, nreads, repoLsn, cache, invalPos>>

Gate(c) ==
    /\ req[c].pc = "gate"
    /\ \E a \in Answers(c, "gate") :
         /\ req' = [req EXCEPT ![c] = [@ EXCEPT !.pc = "done",
                       !.res = IF Has("hold", a.p) THEN "409" ELSE "200"]]
         /\ sess' = Saw(c, a)
    /\ UNCHANGED <<log, applied, wr, nreads, seen, repoLsn, cache, invalPos>>

Next ==
    \/ \E op \in Ops : Commit(op) \/ Ack(op)
    \/ \E r \in Replicas : Apply(r)
    \/ Notify \/ CacheExpire
    \/ \E c \in Clients : Start(c) \/ Auth(c) \/ Lookup(c) \/ Gate(c)

Fairness ==
    /\ \A r \in Replicas : WF_vars(Apply(r))
    /\ \A op \in Ops : WF_vars(Ack(op))
    /\ \A c \in Clients : WF_vars(Auth(c) \/ Lookup(c) \/ Gate(c))

Spec == Init /\ [][Next]_vars /\ Fairness

(* ----------------------------- properties ------------------------------ *)

TypeOK ==
    /\ \A r \in Replicas : applied[r] <= Len(log)
    /\ \A op \in Ops : wr[op] \in {"idle", "committed", "acked"}
    /\ \A c \in Clients :
         /\ req[c].pc \in {"idle", "auth", "lookup", "gate", "done"}
         /\ req[c].res \in {"none", "401", "404", "409", "200"}
         /\ sess[c] <= Len(log)
    /\ cache.st \in {"none", "valid"} /\ repoLsn <= Len(log)

\* Once a client's publish was acknowledged, its later GET never answers
\* not-found.
ReadYourWrites == \A c \in Clients : req[c].sPub => req[c].res # "404"

\* A request that starts after a revoke was acknowledged is never
\* authenticated with the revoked credential.
NoRevokedAccept == \A c \in Clients : req[c].sRev => ~req[c].authed

\* A download that starts after a hold was acknowledged never serves.
NoHeldServe == \A c \in Clients : req[c].sHeld => req[c].res # "200"

\* A client never finds the artifact and later does not.
MonotonicReads == \A c \in Clients : seen[c] => req[c].found # "no"

\* Stronger than ReadYourWrites and outside what a session can give: after
\* ANY acknowledged publish, every client's later GET finds the artifact
\* (CI publishes, a different job installs).
ReadAfterAnyPublish == \A c \in Clients : req[c].sAny => req[c].res # "404"

\* AuthCache: no cached decision was read from a snapshot older than the
\* invalidation this process has applied.
CacheFresh == cache.st = "valid" => cache.pos >= invalPos

\* AuthCache: a request that starts after the revoke was acknowledged AND
\* its eviction was applied here is not authenticated. (Before the eviction
\* arrives a cached decision is honoured wherever it was read from; that
\* window exists today and is bounded by the NOTIFY delivery or the TTL.)
NoAcceptAfterEvict == \A c \in Clients : req[c].sEvict => ~req[c].authed

\* Sanity, expected to FAIL in a passing design: the publisher's own
\* read-after-write is never answered 200 from a standby. A design that
\* passes the properties above by never using the standby passes this too.
ReplicaNeverServes ==
    \A c \in Clients : ~(req[c].sPub /\ req[c].res = "200" /\ req[c].viaRep)

\* A write is not left unacknowledged ("syncApply" waits on the standbys)
\* and a download in flight gets its answer.
WritesAcked == \A op \in Ops : (wr[op] = "committed") ~> (wr[op] = "acked")
ReadsAnswered ==
    \A c \in Clients : (req[c].pc \in {"auth", "lookup", "gate"}) ~> (req[c].pc = "done")
=============================================================================
