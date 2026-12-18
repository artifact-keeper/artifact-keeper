--------------------------- MODULE ProxySingleFlight ---------------------------
(***************************************************************************)
(* Cross-replica single-flight of one proxy-cache key on the streaming     *)
(* path, and the cache publish its writers race on.                        *)
(*                                                                         *)
(* Mirrors (backend/src/services):                                         *)
(*   Check        try_streaming_cache_hit / open_cached_stream_prefetched  *)
(*                (proxy_service.rs ~9128, ~9546): the sidecar is read     *)
(*                through the per-process metadata LRU, which memoises a   *)
(*                miss; a hit is served only when the live object's ETag   *)
(*                equals the sidecar's pin (#1051), and is sent with the   *)
(*                sidecar's size and digest                                *)
(*   Elect        acquire_stream_slot (proxy_hydration.rs ~800): the       *)
(*                in-process slot; Leader, Follower (subscribed before the *)
(*                leader started emitting) or FallBack                     *)
(*   LockTry,     open_as_cluster_leader (~1428): try_acquire; if lost,    *)
(*   LockWait     a wait permit, then acquire_blocking for wait_timeout;   *)
(*                woken = the remote leader published = ReElect; timed     *)
(*                out, no permit, or a lock error = fetch as a per-process *)
(*                leader without the lock                                  *)
(*   Open         open_leader: one upstream fetch, `started` flips         *)
(*   ClientEnd    the leader's client body ends; StreamLeaderLease drops   *)
(*                (slot freed); followers that captured the whole body     *)
(*                get it (watch_leader_fanout, #4012)                      *)
(*   Copy, Measure, Pin, PutSide                                           *)
(*                CachePersister::tee_stream's writer tail                 *)
(*                (proxy_service.rs ~4403, ~4431, ~4517, ~4600): copy the  *)
(*                staging object onto the live key; size() of the live key *)
(*                vs the staged size (#4630, discard_bad_publish on a      *)
(*                mismatch); HEAD the live key for the ETag pin; put the   *)
(*                sidecar (its own size and digest, the pin just read),    *)
(*                then invalidate this process's LRU entry                 *)
(*   Release      hold_lease_until_published / release_after_publish       *)
(*                (~1522, ~1571): the cluster lock is released after the   *)
(*                publish ends, not at client EOF (#4013)                  *)
(*   Reenter      Ok(None): forget_cached_sidecar_miss (#4013), then check *)
(*                again; after MaxReenter re-entries, an uncoordinated     *)
(*                fetch                                                    *)
(*   Faults       a lock wait that times out, a lock error, the lock's     *)
(*                connection dying mid-fill (or LEASE_PUBLISH_WAIT_MAX     *)
(*                passing), a cancelled leader; MaxFaults of them          *)
(*                                                                         *)
(* Backend: S3-compatible, single-part objects, so the ETag is the body's  *)
(* MD5 and two writers of the same bytes pin the same ETag. Bodies are     *)
(* versions 1 and 2 of the upstream object (the upstream may change once   *)
(* between two fetches); SameSize says whether they have equal sizes.      *)
(* Version 0 means absent.                                                 *)
(*                                                                         *)
(* Not modelled: the buffered path (coordinate / elect_buffered), whose    *)
(* remote follower polls and falls back to a local produce after           *)
(* wait_timeout, the same second-writer case as a stream lock wait that    *)
(* times out; the filesystem backend (no pin; evict_if_unpinned_body_      *)
(* disagrees and verify_cached_body cover it); quarantine holds; catalog   *)
(* rows; detached fills that outlive a cancelled client.                   *)
(*                                                                         *)
(* Reverts (to sanity-check the model against fixed history):             *)
(*   "releaseAtEof"   the cluster lock drops at client EOF (pre-#4013)     *)
(*   "slotLeak"       a cancelled leader's slot is not freed (2b2688c9)    *)
(*   "earlyHandle"    a follower is handed the body as it streams          *)
(*                    (pre-#4012): a leader failure tears its 200          *)
(* Fixes:                                                                  *)
(*   "recheckAfterLock"  the lock winner re-reads the sidecar (past its    *)
(*                    memoised miss) before opening upstream               *)
(*   "pinOwn"         the writer pins only an ETag that is its own body's  *)
(*                    (compare the live ETag with the staging object's),   *)
(*                    else writes no sidecar                               *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Reqs,        \* requests; the first letter names the replica
          SameSize,    \* versions 1 and 2 have the same size
          MaxFaults,
          MaxReenter,
          Permits,     \* wait permits per replica (0 = never wait)
          Reverts,
          Fixes

Replicas == {"a", "b"}
Rep(q) == IF q \in {"a1", "a2", "a3"} THEN "a" ELSE "b"
Size(v) == IF v = 2 /\ ~SameSize THEN 2 ELSE 1

VARIABLES
    up,        \* upstream's current version (1 or 2)
    body,      \* live cache object's version, 0 = none
    side,      \* sidecar [v |-> version it describes, pin |-> ETag version]
    lock,      \* cluster lock holder: "none" or a request
    slot,      \* [Replicas -> "none" | request]  in-process stream leader
    started,   \* [Replicas -> BOOLEAN]
    lru,       \* [Replicas -> BOOLEAN] memoised sidecar miss
    pc, ver, held, pin, re,
    fetches,   \* upstream fetches so far
    faults,
    torn,      \* some 200 went out whose body is not the bytes it declared
    upChanged

vars == <<up, body, side, lock, slot, started, lru, pc, ver, held, pin, re,
          fetches, faults, torn, upChanged>>

NoSide == [v |-> 0, pin |-> 0]

Init ==
    /\ up = 1 /\ body = 0 /\ side = NoSide
    /\ lock = "none"
    /\ slot = [r \in Replicas |-> "none"]
    /\ started = [r \in Replicas |-> FALSE]
    /\ lru = [r \in Replicas |-> FALSE]
    /\ pc = [q \in Reqs |-> "check"]
    /\ ver = [q \in Reqs |-> 0]
    /\ held = [q \in Reqs |-> FALSE]
    /\ pin = [q \in Reqs |-> 0]
    /\ re = [q \in Reqs |-> 0]
    /\ fetches = 0 /\ faults = 0 /\ torn = FALSE /\ upChanged = FALSE

Set(q, l) == pc' = [pc EXCEPT ![q] = l]

(* ------------------------------- reads --------------------------------- *)

Hit == side.v # 0 /\ body # 0 /\ side.pin = body

\* A writer of this replica in its publish tail (client body ended, sidecar
\* not yet written): load_cache_metadata_awaiting_publish (proxy_service.rs
\* ~12766, #3335) waits for it, at most TEE_PUBLISH_WAIT_MAX, then re-reads.
TailWriter(r) == \E x \in Reqs : Rep(x) = r /\ pc[x] \in {"copy", "measure", "pin", "put"}

\* A fresh hit: a sidecar, an object, and the object's ETag equal to the pin.
Check(q) ==
    LET r == Rep(q) IN
    /\ pc[q] = "check"
    /\ IF ~lru[r] /\ Hit
         THEN \* served with side.v's size and digest; verify_cached_body
              \* (#4323) aborts a mismatching body before its last chunk and
              \* evicts the entry, so the 200 is torn once and then heals
              /\ torn' = (torn \/ side.v # body)
              /\ IF side.v # body
                   THEN body' = 0 /\ side' = NoSide
                   ELSE UNCHANGED <<body, side>>
              /\ Set(q, "done")
              /\ UNCHANGED <<lru, faults>>
         ELSE /\ \/ ~TailWriter(r) /\ UNCHANGED faults
                 \/ TailWriter(r) /\ faults < MaxFaults /\ faults' = faults + 1
              /\ lru' = IF side.v = 0 \/ lru[r] THEN [lru EXCEPT ![r] = TRUE] ELSE lru
              /\ Set(q, "elect")
              /\ UNCHANGED <<torn, body, side>>
    /\ UNCHANGED <<up, lock, slot, started, ver, held, pin, re,
                   fetches, upChanged>>

Elect(q) ==
    LET r == Rep(q) IN
    /\ pc[q] = "elect"
    /\ IF slot[r] = "none"
         THEN /\ slot' = [slot EXCEPT ![r] = q]
              /\ Set(q, "lock")
         ELSE /\ Set(q, IF started[r] THEN "fallback" ELSE "follow")
              /\ UNCHANGED slot
    /\ UNCHANGED <<up, body, side, lock, started, lru, ver, held, pin, re,
                   fetches, faults, torn, upChanged>>

\* As built the winner opens upstream at once. recheckAfterLock: it first
\* re-reads the sidecar past its memoised miss, and on a hit drops the lock
\* and its slot and re-reads the cache (as a ReElect does).
LockTry(q) ==
    LET r == Rep(q) IN
    /\ pc[q] = "lock"
    /\ \/ /\ lock = "none"
          /\ ~("recheckAfterLock" \in Fixes /\ Hit)
          /\ lock' = q /\ held' = [held EXCEPT ![q] = TRUE]
          /\ Set(q, "open") /\ UNCHANGED <<faults, slot, lru>>
       \/ /\ lock = "none"
          /\ "recheckAfterLock" \in Fixes /\ Hit
          /\ slot' = [slot EXCEPT ![r] = "none"]
          /\ lru' = [lru EXCEPT ![r] = FALSE]
          /\ pc' = [x \in Reqs |->
                      IF x = q THEN "check"
                      ELSE IF Rep(x) = r /\ pc[x] \in {"follow", "fallback"}
                        THEN "reenter" ELSE pc[x]]
          /\ UNCHANGED <<lock, held, faults>>
       \/ /\ lock # "none"
          /\ Set(q, IF Permits > 0 THEN "wait" ELSE "open")
          /\ UNCHANGED <<lock, held, faults, slot, lru>>
       \/ /\ faults < MaxFaults                          \* lock error
          /\ faults' = faults + 1
          /\ Set(q, "open") /\ UNCHANGED <<lock, held, slot, lru>>
    /\ UNCHANGED <<up, body, side, started, ver, pin, re, fetches,
                   torn, upChanged>>

\* Woken: the remote leader released after its publish. Release at once,
\* ReElect: drop the slot (followers parked on it fall back too).
LockWake(q) ==
    LET r == Rep(q) IN
    /\ pc[q] = "wait" /\ lock = "none"
    /\ slot' = [slot EXCEPT ![r] = "none"]
    \* the header watch sender drops with the slot: its followers return
    \* Ok(None) as well
    /\ pc' = [x \in Reqs |->
                IF x = q \/ (Rep(x) = r /\ pc[x] \in {"follow", "fallback"})
                  THEN "reenter" ELSE pc[x]]
    /\ UNCHANGED <<up, body, side, lock, started, lru, ver, held, pin, re,
                   fetches, faults, torn, upChanged>>

LockTimeout(q) ==
    /\ pc[q] = "wait" /\ lock # "none" /\ faults < MaxFaults
    /\ faults' = faults + 1
    /\ Set(q, "open")
    /\ UNCHANGED <<up, body, side, lock, slot, started, lru, ver, held, pin, re,
                   fetches, torn, upChanged>>

\* One upstream fetch. A slot leader flips `started`; an uncoordinated
\* fetch (re-entry budget spent) owns no slot.
Open(q) ==
    LET r == Rep(q) IN
    /\ pc[q] \in {"open", "free"}
    /\ ver' = [ver EXCEPT ![q] = up]
    /\ fetches' = fetches + 1
    /\ started' = IF pc[q] = "open" THEN [started EXCEPT ![r] = TRUE] ELSE started
    /\ Set(q, IF pc[q] = "open" THEN "stream" ELSE "freestream")
    /\ UNCHANGED <<up, body, side, lock, slot, lru, held, pin, re, faults, torn,
                   upChanged>>

FreeSlot(r) == /\ slot' = [slot EXCEPT ![r] = "none"]
               /\ started' = [started EXCEPT ![r] = FALSE]

\* The leader's own client has the whole body; its stream lease drops.
ClientEnd(q) ==
    LET r == Rep(q) IN
    /\ pc[q] \in {"stream", "freestream"}
    /\ IF pc[q] = "stream" THEN FreeSlot(r) ELSE UNCHANGED <<slot, started>>
    /\ IF "releaseAtEof" \in Reverts /\ held[q]
         THEN lock' = "none" /\ held' = [held EXCEPT ![q] = FALSE]
         ELSE UNCHANGED <<lock, held>>
    \* followers that subscribed before the start replay the whole body
    /\ pc' = [x \in Reqs |->
                IF x = q THEN "copy"
                ELSE IF pc[q] = "stream" /\ Rep(x) = r /\ pc[x] \in {"follow", "early"}
                  THEN "done"
                ELSE IF pc[q] = "stream" /\ Rep(x) = r /\ pc[x] = "fallback"
                  THEN "reenter"
                ELSE pc[x]]
    /\ UNCHANGED <<up, body, side, lru, ver, pin, re, fetches, faults, torn,
                   upChanged>>

\* earlyHandle revert: a follower gets its 200 as soon as the leader starts.
EarlyHandle(q) ==
    /\ "earlyHandle" \in Reverts
    /\ pc[q] = "follow" /\ started[Rep(q)]
    /\ Set(q, "early")
    /\ UNCHANGED <<up, body, side, lock, slot, started, lru, ver, held, pin, re,
                   fetches, faults, torn, upChanged>>

\* The leader is cancelled mid-stream (its client went away, or upstream
\* failed). The writer publishes nothing; the lock guard releases (the
\* publish watch closes); followers fall back, or tear under earlyHandle.
Cancel(q) ==
    LET r == Rep(q) IN
    /\ pc[q] = "stream" /\ faults < MaxFaults
    /\ faults' = faults + 1
    /\ IF "slotLeak" \in Reverts THEN UNCHANGED <<slot, started>> ELSE FreeSlot(r)
    /\ lock' = IF held[q] THEN "none" ELSE lock
    /\ held' = [held EXCEPT ![q] = FALSE]
    /\ torn' = (torn \/ \E x \in Reqs : Rep(x) = r /\ pc[x] = "early")
    /\ pc' = [x \in Reqs |->
                IF x = q THEN "done"
                ELSE IF Rep(x) = r /\ pc[x] \in {"follow", "early", "fallback"}
                  THEN (IF "slotLeak" \in Reverts THEN pc[x] ELSE "reenter")
                ELSE pc[x]]
    /\ UNCHANGED <<up, body, side, lru, ver, pin, re, fetches, upChanged>>

(* --------------------------- the writer tail ---------------------------- *)

Copy(q) ==
    /\ pc[q] = "copy"
    /\ body' = ver[q]
    /\ Set(q, "measure")
    /\ UNCHANGED <<up, side, lock, slot, started, lru, ver, held, pin, re,
                   fetches, faults, torn, upChanged>>

ReleaseLock(q) == /\ lock' = IF held[q] THEN "none" ELSE lock
                  /\ held' = [held EXCEPT ![q] = FALSE]

\* #4630: the live key's size against the staged size.
Measure(q) ==
    /\ pc[q] = "measure"
    /\ IF body # 0 /\ Size(body) = Size(ver[q])
         THEN /\ Set(q, "pin") /\ UNCHANGED <<body, lock, held>>
         ELSE /\ body' = 0                               \* discard_bad_publish
              /\ ReleaseLock(q)
              /\ Set(q, "done")
    /\ UNCHANGED <<up, side, slot, started, lru, ver, pin, re, fetches, faults,
                   torn, upChanged>>

Pin(q) ==
    /\ pc[q] = "pin"
    /\ IF "pinOwn" \in Fixes /\ body # ver[q]
         THEN /\ ReleaseLock(q) /\ Set(q, "done") /\ UNCHANGED pin
         ELSE /\ pin' = [pin EXCEPT ![q] = body]
              /\ Set(q, "put") /\ UNCHANGED <<lock, held>>
    /\ UNCHANGED <<up, body, side, slot, started, lru, ver, re, fetches, faults,
                   torn, upChanged>>

PutSide(q) ==
    /\ pc[q] = "put"
    /\ side' = [v |-> ver[q], pin |-> pin[q]]
    /\ lru' = [lru EXCEPT ![Rep(q)] = FALSE]
    /\ ReleaseLock(q)
    /\ Set(q, "done")
    /\ UNCHANGED <<up, body, slot, started, ver, pin, re, fetches, faults, torn,
                   upChanged>>

(* ------------------------------- others -------------------------------- *)

Reenter(q) ==
    /\ pc[q] = "reenter"
    /\ lru' = [lru EXCEPT ![Rep(q)] = FALSE]
    /\ IF re[q] < MaxReenter
         THEN /\ re' = [re EXCEPT ![q] = re[q] + 1] /\ Set(q, "check")
         ELSE /\ Set(q, "free") /\ UNCHANGED re
    /\ UNCHANGED <<up, body, side, lock, slot, started, ver, held, pin, fetches,
                   faults, torn, upChanged>>

\* The lock's session dies mid-fill, or LEASE_PUBLISH_WAIT_MAX passes:
\* the lock is free while its holder still writes.
LockLost ==
    /\ lock # "none" /\ faults < MaxFaults
    /\ faults' = faults + 1
    /\ held' = [held EXCEPT ![lock] = FALSE]
    /\ lock' = "none"
    /\ UNCHANGED <<up, body, side, slot, started, lru, pc, ver, pin, re,
                   fetches, torn, upChanged>>

UpstreamChanges ==
    /\ ~upChanged /\ up = 1
    /\ up' = 2 /\ upChanged' = TRUE
    /\ UNCHANGED <<body, side, lock, slot, started, lru, pc, ver, held, pin,
                   re, fetches, faults, torn>>

Step(q) ==
    \/ Check(q) \/ Elect(q) \/ LockTry(q) \/ LockWake(q) \/ LockTimeout(q)
    \/ Open(q) \/ ClientEnd(q) \/ EarlyHandle(q) \/ Cancel(q)
    \/ Copy(q) \/ Measure(q) \/ Pin(q) \/ PutSide(q) \/ Reenter(q)

Next == \/ \E q \in Reqs : Step(q)
        \/ LockLost
        \/ UpstreamChanges

\* Progress steps are weakly fair; faults and the upstream change are not.
Progress(q) ==
    \/ Check(q) \/ Elect(q) \/ LockWake(q) \/ Open(q) \/ ClientEnd(q)
    \/ Copy(q) \/ Measure(q) \/ Pin(q) \/ PutSide(q) \/ Reenter(q)
    \/ (LockTry(q) /\ faults' = faults)

Spec == Init /\ [][Next]_vars /\ \A q \in Reqs : WF_vars(Progress(q))

(* ------------------------------ properties ------------------------------ *)

\* A hit the pin check would pass describes the bytes it would serve.
Agreement == (side.v # 0 /\ body # 0 /\ side.pin = body) => side.v = body

NoTornServe == ~torn

\* With no fault, one upstream fetch serves every request.
OneFetch == faults = 0 => fetches <= 1

AllDone == <>(\A q \in Reqs : pc[q] = "done")
================================================================================
