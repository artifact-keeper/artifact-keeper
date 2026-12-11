----------------------- MODULE EventPartitionRotation -----------------------
(***************************************************************************)
(* DESIGN-PHASE MODEL. No code implements this protocol. It is a candidate *)
(* from #6982 ("Partition event tables by time"), written to find out      *)
(* which guards a safe design needs before anyone builds it. The other     *)
(* models in this directory mirror code as built; this one mirrors a       *)
(* proposal, and its counterexamples are arguments about a design.         *)
(*                                                                         *)
(* Design under test: download_statistics becomes a table range-           *)
(* partitioned by downloaded_at, one partition per period. A maintenance   *)
(* worker on every backend replica creates the partitions that will be     *)
(* needed and drops those older than the retention window. Inserters write *)
(* events stamped with a period.                                           *)
(*                                                                         *)
(* What exists today (backend/src, production code):                       *)
(*   Retention  download_stats_retention.rs: apply_retention (:131) runs   *)
(*              RETAINED_TABLES' batched DELETE ... WHERE downloaded_at <  *)
(*              NOW() - make_interval(days => $1) (:71), every statement   *)
(*              on the DATABASE's clock, under the scheduler lease         *)
(*              "download_stats_retention" (scheduler_service.rs:2011).    *)
(*              SchedulerLease.tla shows a database stall overlaps two     *)
(*              holders (_lapse_overlap), so the two workers here          *)
(*              interleave freely: no mutual exclusion is assumed.         *)
(*   Inserts    a download handler takes a DownloadContext                 *)
(*              (api/middleware/download_telemetry.rs:37) and calls        *)
(*              record_download (services/artifact_service.rs:3998),       *)
(*              which try_enqueues a DownloadStatsEvent on the bounded     *)
(*              queue of services/download_event_dispatch.rs (:176); a     *)
(*              flush worker (:288) batch-INSERTs up to 256 events with    *)
(*              insert_stats_batch (:424). That INSERT names no            *)
(*              downloaded_at, so today a row is stamped DEFAULT NOW() at  *)
(*              the FLUSH and an event cannot arrive late. The model       *)
(*              covers the design in which the event carries the time of   *)
(*              the download (Stamp is its own step), which is what makes  *)
(*              a partition mean "downloads of that day"; with stamping    *)
(*              left at the flush, MaxLate = 0 and Skew = FALSE describe   *)
(*              it.                                                        *)
(*                                                                         *)
(* A worker pass is check-then-act: Decide reads the worker's clock and    *)
(* the catalog and plans; Create and Drop run later as separate DDL        *)
(* transactions. A local clock (a backend replica's, for a worker or an    *)
(* inserter) may read one period ahead of the database's when Skew is on:  *)
(* a few seconds of skew does that near a period boundary. A clock behind  *)
(* is covered by late flushes and stale plans.                             *)
(*                                                                         *)
(* PostgreSQL behaviour relied on: a row whose period has no partition     *)
(* fails the INSERT (the whole multi-row statement), or goes to the        *)
(* DEFAULT partition when there is one; CREATE ... PARTITION OF fails      *)
(* while the default partition holds a row of that range; now() is fixed   *)
(* at transaction start while the row is routed after the statement got    *)
(* its locks, which is why FlushCheck and FlushInsert are two steps even   *)
(* if the expiry test is written into the INSERT.                          *)
(*                                                                         *)
(* Environment assumption: a pass decides and creates inside every period  *)
(* before the period ends (Tick waits for `fresh`). Without it no amount   *)
(* of create-ahead is enough.                                              *)
(*                                                                         *)
(* Left out: migrating the existing rows, proxy_download_statistics and    *)
(* the other candidate tables, foreign keys and indexes on partitions,     *)
(* DDL lock waits stalling the insert path, a failed DDL statement,        *)
(* queue shedding (already best-effort), replicas that disagree on the     *)
(* retention setting, the per-row fallback after a failed batch            *)
(* (flush_stats_with_fallback), and readers.                               *)
(*                                                                         *)
(* Fixes (candidate guards):                                               *)
(*   "createAhead"      a pass keeps partitions for the current period and *)
(*                      the next Ahead periods (and the migration creates  *)
(*                      them)                                              *)
(*   "createOnDemand"   an inserter that finds no partition creates it     *)
(*   "defaultPartition" a DEFAULT partition catches rows with no partition *)
(*   "sweepDefault"     a pass also DELETEs expired rows from the default  *)
(*                      partition (the batched DELETE of today)            *)
(*   "dropRecheck"      DROP re-reads the database clock under the DDL     *)
(*                      lock and drops only what is expired by it          *)
(*   "createRecheck"    CREATE computes its periods from the database      *)
(*                      clock under the DDL lock, not from the plan        *)
(*   "discardExpired"   an inserter discards an event older than the       *)
(*                      window instead of inserting it. The test and the   *)
(*                      routing of the row are MaxFlushStall period        *)
(*                      boundaries apart at most (a statement or lock      *)
(*                      timeout far below a period gives 1)                *)
(*   "dropGrace"        a partition is dropped one period after it leaves  *)
(*                      the window, not at once                            *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Workers,     \* maintenance workers, e.g. {w1, w2}
          Inserters,   \* flush workers, each carrying one event at a time
          MaxEvents,   \* events stamped in a run
          MaxClock,    \* the clock runs 0..MaxClock
          Retention,   \* periods kept besides the current one
          Ahead,       \* "createAhead": future periods kept ready
          MaxLate,     \* an event is flushed at most this many periods late
          MaxFlushStall, \* period boundaries that may pass between an
                       \* inserter's expiry test and its INSERT being routed
          Skew,        \* TRUE: a local clock may read one period ahead
          Fixes

VARIABLES
    clock,      \* the database's period
    parts,      \* periods that have a partition
    rows,       \* [Periods -> Nat] events stored in each partition
    dflt,       \* [Periods -> Nat] events of each period in the default partition
    acked,      \* [Periods -> Nat] events whose insert succeeded
    ins,        \* [Inserters -> [pc, s, ck]] s = the event's stamp, ck = the
                \* clock its expiry test read
    nev,        \* events stamped so far
    wk,         \* [Workers -> [pc, create, drop, at]] the plan and when it was made
    fresh,      \* a pass decided and created within the current period
    dropped,    \* periods whose partition retention has dropped
    missed,     \* an INSERT failed for lack of a partition, or went to default
    homeless,   \* ... and the event was inside the window
    earlyDrop,  \* a DROP removed an event inside the window
    resurrected \* a partition was re-created after its period expired

vars == <<clock, parts, rows, dflt, acked, ins, nev, wk, fresh, dropped,
          missed, homeless, earlyDrop, resurrected>>

Fix(f) == f \in Fixes
Periods == 0..(MaxClock + Ahead + 1)

Expired(p, c) == p + Retention < c                 \* p is outside the window at c
Grace == IF Fix("dropGrace") THEN 1 ELSE 0
Droppable(p, c) == p + Retention + Grace < c
Want(c) == IF Fix("createAhead") THEN c..(c + Ahead) ELSE {c}
Local == IF Skew THEN {clock, clock + 1} ELSE {clock}

WkIdle == [pc |-> "idle", create |-> {}, drop |-> {}, at |-> 0]
InIdle == [pc |-> "idle", s |-> 0, ck |-> 0]

Init ==
    /\ clock = 0
    /\ parts = Want(0)                   \* the migration creates these
    /\ rows = [p \in Periods |-> 0]
    /\ dflt = [p \in Periods |-> 0]
    /\ acked = [p \in Periods |-> 0]
    /\ ins = [i \in Inserters |-> InIdle]
    /\ nev = 0
    /\ wk = [w \in Workers |-> WkIdle]
    /\ fresh = FALSE
    /\ dropped = {}
    /\ missed = FALSE /\ homeless = FALSE
    /\ earlyDrop = FALSE /\ resurrected = FALSE

(* ------------------------------ the clock ------------------------------ *)

Tick ==
    /\ clock < MaxClock
    /\ fresh
    /\ \A i \in Inserters :
         /\ ins[i].pc # "idle" => clock + 1 <= ins[i].s + MaxLate
         /\ ins[i].pc = "checked" => clock + 1 <= ins[i].ck + MaxFlushStall
    /\ clock' = clock + 1
    /\ fresh' = FALSE
    /\ UNCHANGED <<parts, rows, dflt, acked, ins, nev, wk, dropped,
                   missed, homeless, earlyDrop, resurrected>>

(* ------------------------- maintenance worker -------------------------- *)

\* Read the local clock and the catalog; plan what to create and drop.
Decide(w) ==
    /\ wk[w].pc = "idle"
    /\ \E l \in Local :
         wk' = [wk EXCEPT ![w] = [pc |-> "create",
                                  create |-> Want(l) \ parts,
                                  drop |-> {p \in parts : Droppable(p, l)},
                                  at |-> clock]]
    /\ UNCHANGED <<clock, parts, rows, dflt, acked, ins, nev, fresh, dropped,
                   missed, homeless, earlyDrop, resurrected>>

\* CREATE TABLE IF NOT EXISTS ... PARTITION OF, one per planned period. A
\* period the default partition holds a row of cannot be created.
Create(w) ==
    /\ wk[w].pc = "create"
    /\ LET S == IF Fix("createRecheck") THEN Want(clock) ELSE wk[w].create
           N == {p \in S \ parts : dflt[p] = 0}
       IN /\ parts' = parts \cup N
          /\ resurrected' = (resurrected \/
                             \E p \in N : p \in dropped /\ Expired(p, clock))
    /\ fresh' = (fresh \/ Fix("createRecheck") \/ wk[w].at = clock)
    /\ wk' = [wk EXCEPT ![w].pc = "drop"]
    /\ UNCHANGED <<clock, rows, dflt, acked, ins, nev, dropped,
                   missed, homeless, earlyDrop>>

\* DROP TABLE for each planned partition that still exists.
Drop(w) ==
    /\ wk[w].pc = "drop"
    /\ LET D == {p \in wk[w].drop \cap parts :
                   Fix("dropRecheck") => Droppable(p, clock)}
       IN /\ parts' = parts \ D
          /\ rows' = [p \in Periods |-> IF p \in D THEN 0 ELSE rows[p]]
          /\ dropped' = dropped \cup D
          /\ earlyDrop' = (earlyDrop \/
                           \E p \in D : rows[p] > 0 /\ ~Expired(p, clock))
    /\ dflt' = IF Fix("sweepDefault")
                 THEN [p \in Periods |-> IF Expired(p, clock) THEN 0 ELSE dflt[p]]
                 ELSE dflt
    /\ wk' = [wk EXCEPT ![w] = WkIdle]
    /\ UNCHANGED <<clock, acked, ins, nev, fresh, missed, homeless, resurrected>>

(* ------------------------------ inserter ------------------------------- *)

\* A download is served; its event is stamped on the local clock and queued.
Stamp(i) ==
    /\ ins[i].pc = "idle" /\ nev < MaxEvents
    /\ \E l \in Local : ins' = [ins EXCEPT ![i] = [pc |-> "queued", s |-> l, ck |-> 0]]
    /\ nev' = nev + 1
    /\ UNCHANGED <<clock, parts, rows, dflt, acked, wk, fresh, dropped,
                   missed, homeless, earlyDrop, resurrected>>

\* "discardExpired": test the stamp against the database clock.
FlushCheck(i) ==
    /\ Fix("discardExpired") /\ ins[i].pc = "queued"
    /\ ins' = [ins EXCEPT ![i] = IF Expired(ins[i].s, clock) THEN InIdle
                                 ELSE [@ EXCEPT !.pc = "checked", !.ck = clock]]
    /\ UNCHANGED <<clock, parts, rows, dflt, acked, nev, wk, fresh, dropped,
                   missed, homeless, earlyDrop, resurrected>>

\* The INSERT is routed to the partition of its stamp.
FlushInsert(i) ==
    /\ ins[i].pc = IF Fix("discardExpired") THEN "checked" ELSE "queued"
    /\ LET s == ins[i].s
           inWindow == ~Expired(s, clock)
       IN IF s \in parts
            THEN /\ rows' = [rows EXCEPT ![s] = @ + 1]
                 /\ acked' = [acked EXCEPT ![s] = @ + 1]
                 /\ UNCHANGED <<parts, dflt, missed, homeless, resurrected>>
          ELSE IF Fix("defaultPartition")
            THEN /\ dflt' = [dflt EXCEPT ![s] = @ + 1]
                 /\ acked' = [acked EXCEPT ![s] = @ + 1]
                 /\ missed' = TRUE
                 /\ homeless' = (homeless \/ inWindow)
                 /\ UNCHANGED <<parts, rows, resurrected>>
          ELSE IF Fix("createOnDemand")
            THEN /\ parts' = parts \cup {s}
                 /\ rows' = [rows EXCEPT ![s] = @ + 1]
                 /\ acked' = [acked EXCEPT ![s] = @ + 1]
                 /\ resurrected' = (resurrected \/ (s \in dropped /\ ~inWindow))
                 /\ UNCHANGED <<dflt, missed, homeless>>
          ELSE   /\ missed' = TRUE                    \* the INSERT fails
                 /\ homeless' = (homeless \/ inWindow)
                 /\ UNCHANGED <<parts, rows, dflt, acked, resurrected>>
    /\ ins' = [ins EXCEPT ![i] = InIdle]
    /\ UNCHANGED <<clock, nev, wk, fresh, dropped, earlyDrop>>

Next ==
    \/ Tick
    \/ \E w \in Workers : Decide(w) \/ Create(w) \/ Drop(w)
    \/ \E i \in Inserters : Stamp(i) \/ FlushCheck(i) \/ FlushInsert(i)

Fairness ==
    /\ \A w \in Workers : WF_vars(Decide(w) \/ Create(w) \/ Drop(w))
    /\ \A i \in Inserters : WF_vars(FlushCheck(i) \/ FlushInsert(i))

Spec == Init /\ [][Next]_vars /\ Fairness

(* ----------------------------- properties ------------------------------ *)

TypeOK ==
    /\ clock \in 0..MaxClock
    /\ parts \subseteq Periods
    /\ \A w \in Workers : wk[w].pc \in {"idle", "create", "drop"}
    /\ \A i \in Inserters : ins[i].pc \in {"idle", "queued", "checked"}
    /\ \A p \in Periods : p \notin parts => rows[p] = 0

\* An event inside the retention window is stored in its own partition: its
\* INSERT neither fails nor lands in the default partition.
InsertHasHome == ~homeless

\* The strict form: no INSERT at all fails for lack of a partition or lands
\* in the default partition, expired events included.
InsertNeverMisses == ~missed

\* No event younger than the retention window is dropped.
NoEarlyDrop == ~earlyDrop

\* Nobody re-creates a partition retention dropped once its period is
\* outside the window.
NoResurrect == ~resurrected

\* Every acknowledged event is present or belongs to an expired period.
Conserved ==
    \A p \in Periods : Expired(p, clock) \/ rows[p] + dflt[p] = acked[p]

\* Everything droppable is eventually gone and stays gone: no partition and
\* no default-partition row of such a period. With "dropGrace" a period is
\* droppable one period later; under a clock that keeps advancing that is
\* the same promise, but this clock stops at MaxClock.
Reclaimed ==
    <>[](\A p \in Periods : Droppable(p, clock) => p \notin parts /\ dflt[p] = 0)

\* Sanity, expected to FAIL: retention never drops a partition holding
\* events. A model whose workers never drop passes NoEarlyDrop trivially.
NeverDrops == \A p \in dropped : acked[p] = 0
=============================================================================
