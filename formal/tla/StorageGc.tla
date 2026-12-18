------------------------------ MODULE StorageGc ------------------------------
(***************************************************************************)
(* One content-addressed storage key K (one storage scope), the artifact   *)
(* rows that name it, and the four actors that add or remove references   *)
(* to it or its object: an upload commit, storage GC's orphan-key sweep,   *)
(* trash restore and trash purge.                                          *)
(*                                                                         *)
(* Mirrors (backend/src):                                                  *)
(*   UPut            the upload writes the object before its commit tx     *)
(*                   (persist path; rewrite_cas_object on Missing)         *)
(*   UGuard          guard_cas_key_for_commit (artifact_service.rs:727):   *)
(*                   upsert the oci_gc_candidates slot (held until commit),*)
(*                   Collecting if leased_at is fresh (15 min,             *)
(*                   GC_DELETE_LEASE_SQL), then HEAD: Missing / Clear      *)
(*   UCommit         insert the artifacts row and commit                   *)
(*                   (begin_guarded_cas_commit, :800)                      *)
(*   GcCheck         claim_orphan_key (storage_gc_service.rs:1661):        *)
(*                   is_still_orphan locks every row of K FOR UPDATE and   *)
(*                   evaluates the orphan predicate (every row trashed and *)
(*                   past retention, no live row)                          *)
(*   GcDeleteRows    DELETE FROM artifacts ... is_deleted = true (:1794):  *)
(*                   picks the rows trashed when it runs, by is_deleted    *)
(*                   alone, and locks them (deleted at commit)             *)
(*   GcJournal       journal_gc_candidates (:1865, :4481): slot upsert;    *)
(*                   the trigger of migration 302 stamps leased_at = now   *)
(*   GcClaimCommit   tx.commit (:1899): rows gone, locks released          *)
(*   GcRecheck       finish_one_claimed_delete (:1981): with no tx open,   *)
(*                   any artifacts row of K (live or trashed) keeps it     *)
(*   GcDelete        storage.delete (:2013)                                *)
(*   GcFinish        finish_journal: drop the slot row                     *)
(*   Restore*        TrashService::restore (trash_service.rs:368): lock    *)
(*                   the row, HEAD, flip is_deleted, commit                *)
(*   Purge*          TrashService::purge (:471): lock the row and every    *)
(*                   row of K (LOCK_KEY_ROWS_SQL), KEY_STILL_REFERENCED_SQL,*)
(*                   delete the row, storage.delete (:546), commit         *)
(*                                                                         *)
(* READ COMMITTED: a statement sees only committed rows, so an upload's    *)
(* row is invisible to everyone until UCommit. Time moves only by Tick, so *)
(* a stall is any run of Ticks between two steps of one actor.            *)
(*                                                                         *)
(* Left out: the candidate sweep and the OCI blob sweep (other journal     *)
(* writers of the same slot), artifact_versions revisions, Maven sidecars, *)
(* proxy-cache keys (never deleted here), a failed HEAD read as "present"  *)
(* (#3517, acknowledged in the code), GC delete failures (release_journal  *)
(* only delays), and objects with no row at all (an upload that rolled     *)
(* back leaves its bytes for the scrubber; out of this sweep's scope).     *)
(*                                                                         *)
(* Fixes:                                                                  *)
(*   "purgeAsGc"     purge takes the GC route: in its tx it journals the   *)
(*                   slot (leased) before its reference check and only     *)
(*                   deletes rows; after commit it re-checks, deletes the  *)
(*                   object and drops the slot                             *)
(*   "gcChecksLease" GC re-reads its lease right before the object delete  *)
(*                   and gives up (releasing it) once the lease is no      *)
(*                   longer fresh; modelled atomically with the delete,    *)
(*                   i.e. ASSUMING the delete request completes within the *)
(*                   time left on the lease (a client timeout below it)    *)
(*   "ownedJournal"  dropping the journal row is guarded by the lease that *)
(*                   writer stamped (WHERE id = $1 AND leased_at = $2, as  *)
(*                   release_journal already is); finish_journal (:2042)   *)
(*                   deletes by id alone, so a second journal writer of    *)
(*                   the same key (purgeAsGc) can drop GC's live lease     *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Rows,         \* paths that can hold a row naming K, e.g. {r1, r2}
          Uploaders,    \* concurrent uploads of K's bytes, e.g. {u1}
          Lease,        \* GC_DELETE_LEASE_SQL, in ticks
          MaxTime,      \* 0 = no time passes (no stalls)
          CommitMayFail,\* TRUE: one purge tx may fail after its object delete
          Fixes

None == "none"
\* A leased_at value. Real leased_at values are microsecond timestamps, so
\* two writers never stamp the same one; the writer is kept beside the tick
\* to say so.
NULL == [t |-> 0, w |-> None]
NoSlot == [ex |-> FALSE, leasedAt |-> NULL]
GcIdle == [pc |-> "idle", lease |-> NULL, d |-> {}]
UsrIdle == [pc |-> "idle", r |-> None, del |-> FALSE, prev |-> NoSlot, lease |-> NULL]

VARIABLES
    row,       \* [Rows -> "none" | "live" | "trashed"]  committed state
    aged,      \* [Rows -> BOOLEAN] trashed past the retention window
    obj,       \* the object exists in storage
    slot,      \* [ex |-> BOOLEAN, leasedAt |-> a Stamp or NULL]
    slotLock,  \* the tx holding the slot row (uncommitted upsert), or None
    lock,      \* [Rows -> tx holding the row lock, or None]
    up,        \* [Uploaders -> [pc, r]]  r = the path it creates
    gc,        \* [pc, lease, d]  lease = leased_at it stamped, d = rows its
               \* DELETE took
    usr,       \* [pc, r, del, prev] the trash user: restore / purge of row r
               \* (prev: the slot before its uncommitted upsert, for rollback)
    now,
    lostTrash, \* a trashed row inside retention was hard-deleted
    failed     \* the one allowed failed purge commit has happened

vars == <<row, aged, obj, slot, slotLock, lock, up, gc, usr, now, lostTrash, failed>>

Live    == {r \in Rows : row[r] = "live"}
Trashed == {r \in Rows : row[r] = "trashed"}
Exists  == Live \cup Trashed

Stamp(who) == [t |-> now + 1, w |-> who]
Fresh(l) == l # NULL /\ now + 1 - l.t < Lease   \* a stamp's t is now+1

Init ==
    /\ row = [r \in Rows |-> IF r = CHOOSE x \in Rows : TRUE THEN "trashed" ELSE "none"]
    /\ aged = [r \in Rows |-> TRUE]
    /\ obj = TRUE
    /\ slot = NoSlot
    /\ slotLock = None
    /\ lock = [r \in Rows |-> None]
    /\ up = [u \in Uploaders |-> [pc |-> "idle", r |-> None]]
    /\ gc = GcIdle
    /\ usr = UsrIdle
    /\ now = 0
    /\ lostTrash = FALSE
    /\ failed = FALSE

FreeFor(t, S) == \A r \in S : lock[r] \in {None, t}
SlotFreeFor(t) == slotLock \in {None, t}
Unlock(t) == [r \in Rows |-> IF lock[r] = t THEN None ELSE lock[r]]

(* ------------------------------ upload --------------------------------- *)

\* Start an upload of K's bytes to a path with no row yet.
UStart(u) ==
    /\ up[u].pc = "idle"
    /\ \E r \in Rows :
         /\ row[r] = "none"
         /\ \A v \in Uploaders : up[v].r # r
         /\ up' = [up EXCEPT ![u] = [pc |-> "put", r |-> r]]
    /\ UNCHANGED <<row, aged, obj, slot, slotLock, lock, gc, usr, now, lostTrash, failed>>

UPut(u) ==
    /\ up[u].pc = "put"
    /\ obj' = TRUE
    /\ up' = [up EXCEPT ![u].pc = "guard"]
    /\ UNCHANGED <<row, aged, slot, slotLock, lock, gc, usr, now, lostTrash, failed>>

\* The guard tx: upsert the slot (blocks behind another holder), then
\* Collecting (roll back, retry) / Missing (rewrite) / Clear (hold, commit).
UGuard(u) ==
    /\ up[u].pc = "guard"
    /\ SlotFreeFor(u)
    /\ IF slot.ex /\ Fresh(slot.leasedAt)
         THEN /\ up' = [up EXCEPT ![u].pc = "guard"]     \* Collecting: retry
              /\ UNCHANGED slotLock
         ELSE /\ slotLock' = u
              /\ up' = [up EXCEPT ![u].pc = IF obj THEN "commit" ELSE "put"]
    /\ UNCHANGED <<row, aged, obj, slot, lock, gc, usr, now, lostTrash, failed>>

UCommit(u) ==
    /\ up[u].pc = "commit"
    /\ row[up[u].r] = "none"
    /\ row' = [row EXCEPT ![up[u].r] = "live"]
    /\ slotLock' = None
    /\ up' = [up EXCEPT ![u] = [pc |-> "done", r |-> None]]
    /\ UNCHANGED <<aged, obj, slot, lock, gc, usr, now, lostTrash, failed>>

(* ------------------------------ storage GC ----------------------------- *)

OrphanNow == Trashed # {} /\ Live = {} /\ \A r \in Trashed : aged[r]

GcCheck ==
    /\ gc.pc = "idle"
    /\ FreeFor("gc", Exists)
    /\ IF OrphanNow
         THEN /\ lock' = [r \in Rows |-> IF r \in Exists THEN "gc" ELSE lock[r]]
              /\ gc' = [gc EXCEPT !.pc = "delrows"]
         ELSE UNCHANGED <<lock, gc>>
    /\ UNCHANGED <<row, aged, obj, slot, slotLock, up, usr, now, lostTrash, failed>>

\* The DELETE is by is_deleted only: a row trashed after GcCheck (it was
\* live then, so not locked) is deleted too, inside its retention window.
GcDeleteRows ==
    /\ gc.pc = "delrows"
    /\ FreeFor("gc", Trashed)
    /\ lock' = [r \in Rows |-> IF r \in Trashed THEN "gc" ELSE lock[r]]
    /\ lostTrash' = (lostTrash \/ \E r \in Trashed : ~aged[r])
    /\ gc' = [gc EXCEPT !.pc = "journal", !.d = Trashed]
    /\ UNCHANGED <<row, aged, obj, slot, slotLock, up, usr, now, failed>>

GcJournal ==
    /\ gc.pc = "journal"
    /\ SlotFreeFor("gc")
    /\ slot' = [ex |-> TRUE, leasedAt |-> Stamp("gc")]
    /\ slotLock' = "gc"
    /\ gc' = [gc EXCEPT !.pc = "claimCommit", !.lease = Stamp("gc")]
    /\ UNCHANGED <<row, aged, obj, lock, up, usr, now, lostTrash, failed>>

GcClaimCommit ==
    /\ gc.pc = "claimCommit"
    /\ row' = [r \in Rows |-> IF r \in gc.d THEN "none" ELSE row[r]]
    /\ lock' = Unlock("gc")
    /\ slotLock' = None
    /\ gc' = [gc EXCEPT !.pc = "recheck", !.d = {}]
    /\ UNCHANGED <<aged, obj, slot, up, usr, now, lostTrash, failed>>

GcRecheck ==
    /\ gc.pc = "recheck"
    /\ IF Exists # {}
         THEN /\ gc' = [gc EXCEPT !.pc = "finish"]       \* still referenced
         ELSE /\ gc' = [gc EXCEPT !.pc = "delete"]
    /\ UNCHANGED <<row, aged, obj, slot, slotLock, lock, up, usr, now, lostTrash, failed>>

GcDelete ==
    /\ gc.pc = "delete"
    /\ IF "gcChecksLease" \in Fixes /\ ~(slot.leasedAt = gc.lease /\ Fresh(gc.lease))
         THEN /\ gc' = [gc EXCEPT !.pc = "finish"]       \* give up
              /\ UNCHANGED obj
         ELSE /\ obj' = FALSE
              /\ gc' = [gc EXCEPT !.pc = "finish"]
    /\ UNCHANGED <<row, aged, slot, slotLock, lock, up, usr, now, lostTrash, failed>>

DropSlot(lease) ==
    IF "ownedJournal" \in Fixes /\ slot.leasedAt # lease THEN slot ELSE NoSlot

GcFinish ==
    /\ gc.pc = "finish"
    /\ SlotFreeFor("gc")
    /\ slot' = DropSlot(gc.lease)
    /\ gc' = GcIdle
    /\ UNCHANGED <<row, aged, obj, slotLock, lock, up, usr, now, lostTrash, failed>>

(* ------------------------------ trash user ----------------------------- *)

Trash ==
    /\ usr.pc = "idle"
    /\ \E r \in Live :
         /\ lock[r] = None
         /\ row' = [row EXCEPT ![r] = "trashed"]
         /\ aged' = [aged EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<obj, slot, slotLock, lock, up, gc, usr, now, lostTrash, failed>>

Age ==
    /\ \E r \in Trashed : ~aged[r] /\ aged' = [aged EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<row, obj, slot, slotLock, lock, up, gc, usr, now, lostTrash, failed>>

RestoreLock ==
    /\ usr.pc = "idle"
    /\ \E r \in Trashed :
         /\ lock[r] = None
         /\ IF obj                                         \* HEAD
              THEN /\ lock' = [lock EXCEPT ![r] = "usr"]
                   /\ usr' = [UsrIdle EXCEPT !.pc = "restore", !.r = r]
              ELSE UNCHANGED <<lock, usr>>                 \* 409, no change
    /\ UNCHANGED <<row, aged, obj, slot, slotLock, up, gc, now, lostTrash, failed>>

RestoreCommit ==
    /\ usr.pc = "restore"
    /\ row' = [row EXCEPT ![usr.r] = "live"]
    /\ lock' = Unlock("usr")
    /\ usr' = UsrIdle
    /\ UNCHANGED <<aged, obj, slot, slotLock, up, gc, now, lostTrash, failed>>

PurgeAsGc == "purgeAsGc" \in Fixes

\* Lock the row and every row of K, then (as built) check references; with
\* purgeAsGc, journal the slot first and check after it.
PurgeLock ==
    /\ usr.pc = "idle"
    /\ \E r \in Trashed :
         /\ FreeFor("usr", Exists)
         /\ lock' = [x \in Rows |-> IF x \in Exists THEN "usr" ELSE lock[x]]
         /\ usr' = [UsrIdle EXCEPT !.pc = IF PurgeAsGc THEN "pjournal" ELSE "pcheck",
                                   !.r = r]
    /\ UNCHANGED <<row, aged, obj, slot, slotLock, up, gc, now, lostTrash, failed>>

PurgeJournal ==
    /\ usr.pc = "pjournal"
    /\ SlotFreeFor("usr")
    /\ slot' = [ex |-> TRUE, leasedAt |-> Stamp("usr")]
    /\ slotLock' = "usr"
    /\ usr' = [usr EXCEPT !.pc = "pcheck", !.prev = slot, !.lease = Stamp("usr")]
    /\ UNCHANGED <<row, aged, obj, lock, up, gc, now, lostTrash, failed>>

PurgeCheck ==
    /\ usr.pc = "pcheck"
    /\ usr' = [usr EXCEPT !.pc = IF PurgeAsGc THEN "pcommit" ELSE "pdelete",
                          !.del = (Exists \ {usr.r} = {})]
    /\ UNCHANGED <<row, aged, obj, slot, slotLock, lock, up, gc, now, lostTrash, failed>>

\* As built: storage.delete inside the tx, before the commit.
PurgeDelete ==
    /\ usr.pc = "pdelete"
    /\ obj' = IF usr.del THEN FALSE ELSE obj
    /\ usr' = [usr EXCEPT !.pc = "pcommit"]
    /\ UNCHANGED <<row, aged, slot, slotLock, lock, up, gc, now, lostTrash, failed>>

PurgeCommit ==
    /\ usr.pc = "pcommit"
    /\ row' = [row EXCEPT ![usr.r] = "none"]
    /\ lock' = Unlock("usr")
    /\ slotLock' = IF slotLock = "usr" THEN None ELSE slotLock
    /\ usr' = [usr EXCEPT !.pc = IF PurgeAsGc /\ usr.del THEN "precheck"
                                 ELSE IF PurgeAsGc THEN "pfinish" ELSE "idle"]
    /\ UNCHANGED <<aged, obj, slot, up, gc, now, lostTrash, failed>>

PurgeCommitFails ==
    /\ CommitMayFail /\ ~failed
    /\ usr.pc = "pcommit"
    /\ failed' = TRUE
    /\ lock' = Unlock("usr")
    /\ slotLock' = IF slotLock = "usr" THEN None ELSE slotLock
    /\ slot' = IF slotLock = "usr" THEN usr.prev ELSE slot   \* rolled back
    /\ usr' = UsrIdle
    /\ UNCHANGED <<row, aged, obj, up, gc, now, lostTrash>>

\* purgeAsGc, after the commit: the GC delete phase for this key.
PurgeRecheck ==
    /\ usr.pc = "precheck"
    /\ usr' = [usr EXCEPT !.pc = IF Exists = {} THEN "pobj" ELSE "pfinish"]
    /\ UNCHANGED <<row, aged, obj, slot, slotLock, lock, up, gc, now, lostTrash, failed>>

PurgeObjDelete ==
    /\ usr.pc = "pobj"
    /\ obj' = IF "gcChecksLease" \in Fixes /\ ~(slot.leasedAt = usr.lease /\ Fresh(usr.lease))
               THEN obj ELSE FALSE
    /\ usr' = [usr EXCEPT !.pc = "pfinish"]
    /\ UNCHANGED <<row, aged, slot, slotLock, lock, up, gc, now, lostTrash, failed>>

PurgeFinish ==
    /\ usr.pc = "pfinish"
    /\ SlotFreeFor("usr")
    /\ slot' = DropSlot(usr.lease)
    /\ usr' = UsrIdle
    /\ UNCHANGED <<row, aged, obj, slotLock, lock, up, gc, now, lostTrash, failed>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<row, aged, obj, slot, slotLock, lock, up, gc, usr, lostTrash, failed>>

Next ==
    \/ \E u \in Uploaders : UStart(u) \/ UPut(u) \/ UGuard(u) \/ UCommit(u)
    \/ GcCheck \/ GcDeleteRows \/ GcJournal \/ GcClaimCommit \/ GcRecheck \/ GcDelete \/ GcFinish
    \/ Trash \/ Age \/ RestoreLock \/ RestoreCommit
    \/ PurgeLock \/ PurgeJournal \/ PurgeCheck \/ PurgeDelete \/ PurgeCommit
    \/ PurgeCommitFails \/ PurgeRecheck \/ PurgeObjDelete \/ PurgeFinish
    \/ Tick

Fairness ==
    /\ \A u \in Uploaders : WF_vars(UPut(u)) /\ WF_vars(UGuard(u)) /\ WF_vars(UCommit(u))
    /\ WF_vars(GcCheck) /\ WF_vars(GcDeleteRows) /\ WF_vars(GcJournal)
    /\ WF_vars(GcClaimCommit)
    /\ WF_vars(GcRecheck) /\ WF_vars(GcDelete) /\ WF_vars(GcFinish)
    /\ WF_vars(RestoreCommit) /\ WF_vars(PurgeJournal) /\ WF_vars(PurgeCheck)
    /\ WF_vars(PurgeDelete) /\ WF_vars(PurgeCommit) /\ WF_vars(PurgeRecheck)
    /\ WF_vars(PurgeObjDelete) /\ WF_vars(PurgeFinish) /\ WF_vars(Age)

Spec == Init /\ [][Next]_vars /\ Fairness

(* ------------------------------ properties ----------------------------- *)

TypeOK ==
    /\ \A r \in Rows : row[r] \in {"none", "live", "trashed"}
    /\ obj \in BOOLEAN

\* S1, live rows: every committed live row's object exists.
LiveHasBytes == Live # {} => obj

\* S1, trashed rows: a committed trashed row is restorable (its object
\* exists), except the one a purge has locked and is removing right now.
TrashedHasBytes ==
    \A r \in Trashed : obj \/ (usr.r = r /\ usr.pc \in {"pcommit"})

\* A trashed row is hard-deleted only after its retention window (purge is
\* the operator's explicit exception and is not counted).
RetentionRespected == ~lostTrash

\* Liveness: a key whose rows are all trashed and past retention, with no
\* live row, is reaped by GC; and a key GC found unreferenced after its
\* claim loses its object (or gains a reference again).
OrphanReaped  == OrphanNow ~> ~OrphanNow
ObjectFreed   == (gc.pc = "delete") ~> (~obj \/ Exists # {} \/ gc.pc # "delete")
ObjectFreedStrict == (gc.pc = "delete") ~> (~obj \/ Exists # {})
=============================================================================
