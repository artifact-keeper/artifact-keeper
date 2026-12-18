------------------------------ MODULE OciBlobGc ------------------------------
(***************************************************************************)
(* OCI blob mark/sweep against a manifest push and a cross-repository      *)
(* mount, for one digest on a cloud backend (one shared object             *)
(* oci-blobs/<digest>; every repository on the backend protects it).       *)
(*                                                                         *)
(* Mirrors (backend/src):                                                  *)
(*  GcMark     mark_orphan_blob + is_blob_still_orphan(.., false)          *)
(*             storage_gc_service.rs ~2391, ~5090: one tx, FOR UPDATE on   *)
(*             the row, orphan = no manifest_blob_refs on the backend      *)
(*             (BLOB_PROTECTED_BY_REFS_SQL ~209), row older than           *)
(*             MIN_BLOB_AGE_SECS (select_orphan_blobs ~2723)               *)
(*  GcSelect   select_pending_delete_blobs ~2740 (its own statement)       *)
(*  GcClaim    claim_marked_blob ~2489: one tx: FOR UPDATE + re-check      *)
(*             (marked and orphan), lock_cleanup_journal_key, busy check   *)
(*             (live tombstone or fresh journal row), DELETE the row,      *)
(*             publish the tombstone                                       *)
(*  GcRecheck  finish_one_claimed_delete ~1981 ->                          *)
(*             tombstoned_key_is_still_referenced ~4687: any oci_blobs     *)
(*             row, manifest_blob_refs row or other journal row keeps the  *)
(*             object (and drops the tombstone)                            *)
(*  GcDelete   storage.delete, then finish_journal reaps the tombstone     *)
(*             (merged: removes interleavings only)                        *)
(*  Head       blob HEAD api/handlers/oci_v2.rs ~7419-7470: oci_blobs row  *)
(*             (no pending_delete_at filter) then storage.exists (merged)  *)
(*  Register   register_oci_upload_cleanup_key oci_v2.rs ~2028             *)
(*  Write      the object write of the upload                              *)
(*  CommitBlob claim_cleanup_journal_row_for_blob_commit + oci_blobs       *)
(*             INSERT ... pending_delete_at = NULL (~10875)                *)
(*  PutManifest commit_pushed_manifest ~14000 ->                           *)
(*             persist_tag_and_refs_in_tx ~3343: FOR UPDATE on the         *)
(*             referenced rows (zero rows if gone), clear the marker,      *)
(*             INSERT manifest_blob_refs. Nothing checks the rows exist:   *)
(*             there is no MANIFEST_BLOB_UNKNOWN in the code base.         *)
(*  MountRead/MountCheck/MountCommit  try_mount_blob ~8477: SELECT the     *)
(*             source row (no marker filter), storage.exists outside any   *)
(*             tx, then INSERT the target row ON CONFLICT clear marker;    *)
(*             no journal lock, no tombstone check                         *)
(*                                                                         *)
(* Not modelled: filesystem scope (a distinct file per storage_path), the  *)
(* pending-key and unreferenced cleanup-key sweeps, journal-row expiry     *)
(* (24 h), claim expiry and GC crash, image-index manifests, quota.        *)
(* The minimum age is abstracted: only the row present at the start is old *)
(* enough to be marked; a row created during the run never is.             *)
(*                                                                         *)
(* Fixes:                                                                  *)
(*  "headSkipsMarked"    HEAD answers 404 for a marked row                 *)
(*  "manifestChecksBlobs" the manifest PUT refuses (MANIFEST_BLOB_UNKNOWN) *)
(*                       when a referenced oci_blobs row is absent, after  *)
(*                       taking its FOR UPDATE lock                        *)
(*  "mountTakesJournal"  the mount's INSERT runs under                     *)
(*                       lock_cleanup_journal_key and is refused while a   *)
(*                       tombstone for the key is live (not enough: the    *)
(*                       sweep reaps its tombstone right after the delete) *)
(*  "mountLocksSource"   the mount's transaction re-reads the source row   *)
(*                       FOR SHARE and falls back when it is gone; the     *)
(*                       sweep deletes that row in its claim, so a mount   *)
(*                       that still finds it is seen by the sweep's        *)
(*                       re-check (its oci_blobs arm)                      *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Fixes

Repos == {"R1", "R2"}

VARIABLES
    row,      \* [Repos -> "none" | "live" | "marked"]   oci_blobs rows
    old,      \* [Repos -> BOOLEAN] row older than the minimum blob age
    refs,     \* [Repos -> BOOLEAN] a live manifest's manifest_blob_refs row
    obj,      \* the object oci-blobs/<digest> exists
    tomb,     \* "none" | repository whose row the sweep tombstoned
    jr,       \* [Repos -> BOOLEAN] a fresh (un-tombstoned) journal row
    onTomb,   \* [Repos -> BOOLEAN] the push registered onto its repository's
              \* tombstone row (ON CONFLICT (repository_id, storage_key))
    gc,       \* GC pc: "idle" | "claiming" | "claimed" | "deleting"
    cand,     \* repository of the row the sweep is working on
    cl,       \* [Repos -> client pc]
    plan      \* [Repos -> "none" | "push" | "mount"]

vars == <<row, old, refs, obj, tomb, jr, onTomb, gc, cand, cl, plan>>

Init ==
    /\ row = [r \in Repos |-> IF r = "R1" THEN "live" ELSE "none"]
    /\ old = [r \in Repos |-> r = "R1"]
    /\ refs = [r \in Repos |-> FALSE]          \* R1's tag was deleted long ago
    /\ obj = TRUE
    /\ tomb = "none"
    /\ jr = [r \in Repos |-> FALSE]
    /\ onTomb = [r \in Repos |-> FALSE]
    /\ gc = "idle" /\ cand = "R1"
    /\ cl = [r \in Repos |-> "start"]
    /\ plan \in [Repos -> {"none", "push", "mount"}]
    /\ plan["R1"] # "mount"                     \* R1 mounts from nowhere

Orphan == \A r \in Repos : ~refs[r]

(* ------------------------------- GC ------------------------------------ *)

GcMark(r) ==
    /\ gc = "idle"
    /\ row[r] = "live" /\ old[r] /\ Orphan
    /\ row' = [row EXCEPT ![r] = "marked"]
    /\ UNCHANGED <<old, refs, obj, tomb, jr, onTomb, gc, cand, cl, plan>>

GcSelect(r) ==
    /\ gc = "idle"
    /\ row[r] = "marked" /\ Orphan
    /\ gc' = "claiming" /\ cand' = r
    /\ UNCHANGED <<row, old, refs, obj, tomb, jr, onTomb, cl, plan>>

Busy == tomb # "none" \/ \E r \in Repos : jr[r]

GcClaim ==
    /\ gc = "claiming"
    /\ IF row[cand] = "marked" /\ Orphan /\ ~Busy
         THEN /\ row' = [row EXCEPT ![cand] = "none"]
              /\ tomb' = cand
              /\ gc' = "claimed"
         ELSE /\ gc' = "idle"
              /\ UNCHANGED <<row, tomb>>
    /\ UNCHANGED <<old, refs, obj, jr, onTomb, cand, cl, plan>>

Referenced == \/ \E r \in Repos : row[r] # "none" \/ refs[r] \/ jr[r]

GcRecheck ==
    /\ gc = "claimed"
    /\ IF Referenced
         THEN /\ tomb' = "none" /\ gc' = "idle"   \* object kept
         ELSE /\ gc' = "deleting" /\ UNCHANGED tomb
    /\ UNCHANGED <<row, old, refs, obj, jr, onTomb, cand, cl, plan>>

GcDelete ==
    /\ gc = "deleting"
    /\ obj' = FALSE /\ tomb' = "none" /\ gc' = "idle"
    /\ UNCHANGED <<row, old, refs, jr, onTomb, cand, cl, plan>>

GcStep == (\E r \in Repos : GcMark(r) \/ GcSelect(r))
          \/ GcClaim \/ GcRecheck \/ GcDelete

(* ----------------------------- clients --------------------------------- *)
(* "push": HEAD the blob; on 200 skip to the manifest, else upload it.     *)
(* "mount": R2 mounts from R1, falling back to a push when refused.        *)

Head(p) ==
    /\ cl[p] = "start" /\ plan[p] = "push"
    /\ LET present == /\ row[p] # "none" /\ obj
                      /\ "headSkipsMarked" \in Fixes => row[p] # "marked"
       IN cl' = [cl EXCEPT ![p] = IF present THEN "manifest" ELSE "register"]
    /\ UNCHANGED <<row, old, refs, obj, tomb, jr, onTomb, gc, cand, plan>>

\* Refused while another repository's tombstone for the key is live. While
\* its own repository's tombstone is live the upsert lands on that row,
\* which stays a tombstone.
Register(p) ==
    /\ cl[p] = "register"
    /\ IF tomb # "none" /\ tomb # p
         THEN UNCHANGED <<jr, onTomb, cl>>           \* retried later
         ELSE /\ IF tomb = p
                   THEN /\ onTomb' = [onTomb EXCEPT ![p] = TRUE]
                        /\ UNCHANGED jr
                   ELSE /\ jr' = [jr EXCEPT ![p] = TRUE]
                        /\ UNCHANGED onTomb
              /\ cl' = [cl EXCEPT ![p] = "write"]
    /\ UNCHANGED <<row, old, refs, obj, tomb, gc, cand, plan>>

Write(p) ==
    /\ cl[p] = "write"
    /\ obj' = TRUE
    /\ cl' = [cl EXCEPT ![p] = "commit"]
    /\ UNCHANGED <<row, old, refs, tomb, jr, onTomb, gc, cand, plan>>

\* claim_cleanup_journal_row_for_blob_commit: Doomed when any live tombstone
\* exists for the key, or when the push's journal row is gone (a sweep reaped
\* the tombstone it registered onto).
CommitBlob(p) ==
    /\ cl[p] = "commit"
    /\ onTomb' = [onTomb EXCEPT ![p] = FALSE]
    /\ IF tomb # "none" \/ onTomb[p]
         THEN /\ cl' = [cl EXCEPT ![p] = "start"]    \* 503, client retries
              /\ jr' = [jr EXCEPT ![p] = FALSE]
              /\ UNCHANGED <<row, old>>
         ELSE /\ row' = [row EXCEPT ![p] = "live"]
              \* a new row has a fresh created_at: not old enough to mark
              /\ old' = [old EXCEPT ![p] = @ /\ row[p] # "none"]
              /\ jr' = [jr EXCEPT ![p] = FALSE]
              /\ cl' = [cl EXCEPT ![p] = "manifest"]
    /\ UNCHANGED <<refs, obj, tomb, gc, cand, plan>>

PutManifest(p) ==
    /\ cl[p] = "manifest"
    /\ IF "manifestChecksBlobs" \in Fixes /\ row[p] = "none"
         THEN /\ cl' = [cl EXCEPT ![p] = "start"]    \* MANIFEST_BLOB_UNKNOWN
              /\ plan' = [plan EXCEPT ![p] = "push"]
              /\ UNCHANGED <<row, refs>>
         ELSE /\ row' = [row EXCEPT ![p] = IF @ = "marked" THEN "live" ELSE @]
              /\ refs' = [refs EXCEPT ![p] = TRUE]
              /\ cl' = [cl EXCEPT ![p] = "done"]
              /\ UNCHANGED plan
    /\ UNCHANGED <<old, obj, tomb, jr, onTomb, gc, cand>>

MountRead ==
    /\ cl["R2"] = "start" /\ plan["R2"] = "mount"
    /\ cl' = [cl EXCEPT !["R2"] = IF row["R1"] # "none" THEN "mcheck" ELSE "fallback"]
    /\ UNCHANGED <<row, old, refs, obj, tomb, jr, onTomb, gc, cand, plan>>

MountCheck ==
    /\ cl["R2"] = "mcheck"
    /\ cl' = [cl EXCEPT !["R2"] = IF obj THEN "mcommit" ELSE "fallback"]
    /\ UNCHANGED <<row, old, refs, obj, tomb, jr, onTomb, gc, cand, plan>>

MountCommit ==
    /\ cl["R2"] = "mcommit"
    /\ IF \/ "mountTakesJournal" \in Fixes /\ tomb # "none"
          \/ "mountLocksSource" \in Fixes /\ row["R1"] = "none"
         THEN /\ cl' = [cl EXCEPT !["R2"] = "fallback"]
              /\ UNCHANGED <<row, old>>
         ELSE /\ row' = [row EXCEPT !["R2"] = "live"]
              /\ old' = [old EXCEPT !["R2"] = @ /\ row["R2"] # "none"]
              /\ cl' = [cl EXCEPT !["R2"] = "manifest"]
    /\ UNCHANGED <<refs, obj, tomb, jr, onTomb, gc, cand, plan>>

\* An unsatisfiable mount falls back to an ordinary upload.
Fallback ==
    /\ cl["R2"] = "fallback"
    /\ cl' = [cl EXCEPT !["R2"] = "start"]
    /\ plan' = [plan EXCEPT !["R2"] = "push"]
    /\ UNCHANGED <<row, old, refs, obj, tomb, jr, onTomb, gc, cand>>

ClientStep == \/ \E p \in Repos : Head(p) \/ Register(p) \/ Write(p)
                                  \/ CommitBlob(p) \/ PutManifest(p)
              \/ MountRead \/ MountCheck \/ MountCommit \/ Fallback

Next == GcStep \/ ClientStep

Spec == Init /\ [][Next]_vars /\ WF_vars(GcStep) /\ WF_vars(ClientStep)

(* ---------------------------- properties ------------------------------- *)

TypeOK ==
    /\ \A r \in Repos : row[r] \in {"none", "live", "marked"}
    /\ gc \in {"idle", "claiming", "claimed", "deleting"}

\* S2: a live manifest's blob is served: its repository holds the oci_blobs
\* row (blob GET/HEAD read it) and the object exists.
Served == \A r \in Repos : refs[r] => (row[r] # "none" /\ obj)

\* A row the registry answers 200 for has its bytes, except the one the
\* sweep is between claiming and deleting (it already deleted that row).
RowsBacked == \A r \in Repos : row[r] # "none" => obj

\* Every push the client started completes.
PushesFinish == <>[](\A p \in Repos : plan[p] # "none" => cl[p] = "done")

\* An old orphan row is eventually reclaimed, once no push is left to come.
OldOrphan == \E r \in Repos : row[r] # "none" /\ old[r] /\ Orphan
Quiet == \A p \in Repos : plan[p] = "none" \/ cl[p] = "done"
Reclaimed == (OldOrphan /\ Quiet) ~> ~OldOrphan
=============================================================================
