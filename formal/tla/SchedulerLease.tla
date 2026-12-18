---------------------------- MODULE SchedulerLease ----------------------------
(***************************************************************************)
(* A singleton scheduler job across replicas, and graceful shutdown.       *)
(*                                                                         *)
(* Mirrors (backend/src):                                                  *)
(*   Tick       try_acquire_scheduler_lease's is_draining() check          *)
(*              (services/cluster_work.rs); with "inProcessGuard" also the *)
(*              REINDEX_IN_PROCESS swap (services/opensearch_service.rs)   *)
(*   Sql        its upsert: claims when the row is expired OR already      *)
(*              owned by this process (re-entrant), rotating claim_token   *)
(*   Return     the closure after the upsert returns: the token joins the  *)
(*              process's live set, then with_renewed_lease                *)
(*              (services/scheduler_service.rs) spawns the renewal and     *)
(*              starts the job. If the drain already began, the stop token *)
(*              is cancelled, so the job is told to stop at once (merged)  *)
(*   Renew      renew_scheduler_lease_by_token via renewal_loop: fails     *)
(*              (lease lost, job cancelled) when heartbeats are stopped or *)
(*              the token moved; it does not check the expiry              *)
(*   Finish     the job returns (or stops at a boundary once cancelled);   *)
(*              drop(renewal), lease.release (token-guarded), and the      *)
(*              SchedulerLease drop that leaves the live set (merged)      *)
(*   Lapse      heartbeats failing for a TTL (a database stall): the row   *)
(*              expires under a live holder (bounded by MaxLapse)          *)
(*   TtlLapse   the row of an exited holder expires at its TTL             *)
(*   BeginDrain shutdown_drain::drain_then_close: begin() then             *)
(*              stop_scheduler_jobs()                                      *)
(*   Wait       main.rs: wait_for_scheduler_jobs until the job-wait        *)
(*              deadline: returns when the live set is empty, or at the    *)
(*              deadline with the tokens still live                        *)
(*   ReleaseAll release_scheduler_leases_held_by: stop heartbeats, then    *)
(*              expire this owner's unexpired lease unless its token is    *)
(*              still running                                              *)
(*   Exit       main returns; the runtime drops every task                 *)
(*                                                                         *)
(* A claim token is (instance, 1-bit generation): an instance only ever    *)
(* compares the row's token with its own latest one, so one bit keeps     *)
(* tokens fresh with a finite state space.                                 *)
(*                                                                         *)
(* Fixes:                                                                  *)
(*   "inProcessGuard"  a per-process flag per lease, as REINDEX_IN_PROCESS *)
(*                     does for the reindex lease only                     *)
(*   "recheckDrain"    after the upsert returns, before joining the live   *)
(*                     set (no await between), re-check is_draining() and  *)
(*                     give the lease back instead of running the job      *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Replicas,   \* e.g. {r1, r2}
          Drainer,    \* the replica that shuts down
          DrainOn,    \* whether it does
          Triggers,   \* concurrent in-process triggers of the job per replica
          MaxLapse,   \* lease expiries under a live holder (database stalls)
          Fixes

Inst == Replicas \X (1..Triggers)
Rep(i) == i[1]
NoOwner == "none"
NoTok == <<<<NoOwner, 0>>, 0>>

VARIABLES
    lease,    \* [owner, tok, expired]                 scheduler_leases row
    pc,       \* [Inst -> state]
    mytok,    \* [Inst -> token]  the instance's latest claim token
    gen,      \* [Inst -> 0..1]
    lost,     \* [Inst -> BOOLEAN] its lease-loss token has fired
    live,     \* [Replicas -> set of tokens]          live_scheduler_leases()
    sd,       \* [Replicas -> "run"|"draining"|"waited"|"released"|"exited"]
    still,    \* [Replicas -> set of tokens]  wait_for_scheduler_jobs' answer
    hbStopped,\* [Replicas -> BOOLEAN]  SCHEDULER_HEARTBEATS_STOPPED
    lapses,
    handedOver \* tokens whose lease a shutdown release expired (history)

vars == <<lease, pc, mytok, gen, lost, live, sd, still, hbStopped, lapses, handedOver>>

Init ==
    /\ lease = [owner |-> NoOwner, tok |-> NoTok, expired |-> TRUE]
    /\ pc = [i \in Inst |-> "idle"]
    /\ mytok = [i \in Inst |-> NoTok]
    /\ gen = [i \in Inst |-> 0]
    /\ lost = [i \in Inst |-> FALSE]
    /\ live = [r \in Replicas |-> {}]
    /\ sd = [r \in Replicas |-> "run"]
    /\ still = [r \in Replicas |-> {}]
    /\ hbStopped = [r \in Replicas |-> FALSE]
    /\ lapses = 0
    /\ handedOver = {}

Draining(r) == sd[r] # "run"
Alive(r) == sd[r] # "exited"

(* ------------------------------ the job --------------------------------- *)

Tick(i) ==
    /\ pc[i] = "idle" /\ Alive(Rep(i))
    /\ ~Draining(Rep(i))                         \* is_draining() -> Ok(None)
    /\ "inProcessGuard" \in Fixes =>
           \A j \in Inst : (Rep(j) = Rep(i) /\ j # i) => pc[j] = "idle"
    /\ pc' = [pc EXCEPT ![i] = "acq"]
    /\ UNCHANGED <<lease, mytok, gen, lost, live, sd, still, hbStopped, lapses, handedOver>>

Sql(i) ==
    LET r == Rep(i)
        t == <<i, 1 - gen[i]>>
    IN
    /\ pc[i] = "acq"
    /\ IF lease.expired \/ lease.owner = r
         THEN /\ lease' = [owner |-> r, tok |-> t, expired |-> FALSE]
              /\ gen' = [gen EXCEPT ![i] = 1 - @]
              /\ mytok' = [mytok EXCEPT ![i] = t]
              /\ pc' = [pc EXCEPT ![i] = "acqDone"]
         ELSE /\ pc' = [pc EXCEPT ![i] = "idle"]
              /\ UNCHANGED <<lease, gen, mytok>>
    /\ UNCHANGED <<lost, live, sd, still, hbStopped, lapses, handedOver>>

Return(i) ==
    LET r == Rep(i) IN
    /\ pc[i] = "acqDone" /\ Alive(r)
    /\ IF "recheckDrain" \in Fixes /\ Draining(r)
         THEN /\ pc' = [pc EXCEPT ![i] = "abandon"]
              /\ UNCHANGED <<live, lost>>
         ELSE /\ live' = [live EXCEPT ![r] = @ \cup {mytok[i]}]
              /\ pc' = [pc EXCEPT ![i] = "running"]
              /\ lost' = [lost EXCEPT ![i] = Draining(r)]  \* stop already cancelled
    /\ UNCHANGED <<lease, mytok, gen, sd, still, hbStopped, lapses, handedOver>>

\* recheckDrain: give the lease back (token-guarded), never run the job.
Abandon(i) ==
    /\ pc[i] = "abandon" /\ Alive(Rep(i))
    /\ lease' = IF lease.tok = mytok[i] THEN [lease EXCEPT !.expired = TRUE] ELSE lease
    /\ pc' = [pc EXCEPT ![i] = "idle"]
    /\ UNCHANGED <<mytok, gen, lost, live, sd, still, hbStopped, lapses, handedOver>>

Renew(i) ==
    LET r == Rep(i) IN
    /\ pc[i] = "running" /\ ~lost[i] /\ Alive(r)
    /\ IF hbStopped[r] \/ lease.tok # mytok[i]
         THEN /\ lost' = [lost EXCEPT ![i] = TRUE]
              /\ UNCHANGED lease
         ELSE /\ lease' = [lease EXCEPT !.expired = FALSE]
              /\ UNCHANGED lost
    /\ UNCHANGED <<pc, mytok, gen, live, sd, still, hbStopped, lapses, handedOver>>

\* The job ends, or stops at its next boundary once told to.
Finish(i) ==
    LET r == Rep(i) IN
    /\ pc[i] = "running" /\ Alive(r)
    /\ lease' = IF lease.tok = mytok[i] THEN [lease EXCEPT !.expired = TRUE] ELSE lease
    /\ live' = [live EXCEPT ![r] = @ \ {mytok[i]}]
    /\ lost' = [lost EXCEPT ![i] = FALSE]
    /\ pc' = [pc EXCEPT ![i] = "idle"]
    /\ UNCHANGED <<mytok, gen, sd, still, hbStopped, lapses, handedOver>>

\* Heartbeats fail for a whole TTL under a live holder.
Lapse ==
    /\ lapses < MaxLapse
    /\ ~lease.expired /\ lease.owner # NoOwner /\ Alive(lease.owner)
    /\ lease' = [lease EXCEPT !.expired = TRUE]
    /\ lapses' = lapses + 1
    /\ UNCHANGED <<pc, mytok, gen, lost, live, sd, still, hbStopped, handedOver>>

TtlLapse ==
    /\ ~lease.expired /\ lease.owner # NoOwner /\ ~Alive(lease.owner)
    /\ lease' = [lease EXCEPT !.expired = TRUE]
    /\ UNCHANGED <<pc, mytok, gen, lost, live, sd, still, hbStopped, lapses, handedOver>>

(* ----------------------------- shutdown --------------------------------- *)

BeginDrain(r) ==
    /\ DrainOn /\ r = Drainer /\ sd[r] = "run"
    /\ sd' = [sd EXCEPT ![r] = "draining"]
    /\ lost' = [i \in Inst |-> IF Rep(i) = r /\ pc[i] = "running" THEN TRUE ELSE lost[i]]
    /\ UNCHANGED <<lease, pc, mytok, gen, live, still, hbStopped, lapses, handedOver>>

WaitEmpty(r) ==
    /\ sd[r] = "draining" /\ live[r] = {}
    /\ sd' = [sd EXCEPT ![r] = "waited"]
    /\ still' = [still EXCEPT ![r] = {}]
    /\ UNCHANGED <<lease, pc, mytok, gen, lost, live, hbStopped, lapses, handedOver>>

WaitDeadline(r) ==
    /\ sd[r] = "draining" /\ live[r] # {}
    /\ sd' = [sd EXCEPT ![r] = "waited"]
    /\ still' = [still EXCEPT ![r] = live[r]]
    /\ UNCHANGED <<lease, pc, mytok, gen, lost, live, hbStopped, lapses, handedOver>>

ReleaseAll(r) ==
    /\ sd[r] = "waited"
    /\ hbStopped' = [hbStopped EXCEPT ![r] = TRUE]
    /\ LET hit == lease.owner = r /\ ~lease.expired /\ lease.tok \notin still[r]
       IN /\ lease' = IF hit THEN [lease EXCEPT !.expired = TRUE] ELSE lease
          /\ handedOver' = IF hit THEN handedOver \cup {lease.tok} ELSE handedOver
    /\ sd' = [sd EXCEPT ![r] = "released"]
    /\ UNCHANGED <<pc, mytok, gen, lost, live, still, lapses>>

Exit(r) ==
    /\ sd[r] = "released"
    /\ sd' = [sd EXCEPT ![r] = "exited"]
    /\ pc' = [i \in Inst |-> IF Rep(i) = r THEN "dead" ELSE pc[i]]
    /\ live' = [live EXCEPT ![r] = {}]
    /\ UNCHANGED <<lease, mytok, gen, lost, still, hbStopped, lapses, handedOver>>

(* ------------------------------------------------------------------------ *)

InstStep(i) == Tick(i) \/ Sql(i) \/ Return(i) \/ Abandon(i) \/ Renew(i) \/ Finish(i)

Next ==
    \/ \E i \in Inst : InstStep(i)
    \/ Lapse \/ TtlLapse
    \/ \E r \in Replicas : BeginDrain(r) \/ WaitEmpty(r) \/ WaitDeadline(r)
                           \/ ReleaseAll(r) \/ Exit(r)

Fairness ==
    /\ \A i \in Inst : /\ WF_vars(Tick(i)) /\ WF_vars(Sql(i)) /\ WF_vars(Return(i))
                       /\ WF_vars(Abandon(i)) /\ WF_vars(Renew(i)) /\ WF_vars(Finish(i))
    /\ WF_vars(TtlLapse)
    /\ \A r \in Replicas : /\ WF_vars(WaitEmpty(r) \/ WaitDeadline(r))
                           /\ WF_vars(ReleaseAll(r)) /\ WF_vars(Exit(r))

Spec == Init /\ [][Next]_vars /\ Fairness

(* ---------------------------- properties ------------------------------- *)

Running == {i \in Inst : pc[i] = "running"}

\* At most one instance runs the job anywhere.
MutualExclusion == Cardinality(Running) <= 1

\* A shutdown never hands over the lease of a job that runs: no job runs
\* (now or later) under a claim whose lease the shutdown release expired.
ReleaseOnlyWhenStopped ==
    \A i \in Inst : pc[i] = "running" => mytok[i] \notin handedOver

\* An overlap caused by a lapsed lease ends: the old holder is told at its
\* next renewal and stops at its next boundary (#3502).
OverlapEnds == (Cardinality(Running) > 1) ~> (Cardinality(Running) <= 1)

\* Once begun, the drain finishes.
DrainFinishes == (sd[Drainer] = "draining") ~> (sd[Drainer] = "exited")

\* After the drainer exits, a surviving replica runs the job again.
TakenOver ==
    (DrainOn /\ sd[Drainer] = "exited")
        ~> (\E i \in Inst : Rep(i) # Drainer /\ pc[i] = "running")
=============================================================================
