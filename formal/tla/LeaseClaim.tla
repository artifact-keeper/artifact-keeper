----------------------------- MODULE LeaseClaim -----------------------------
(***************************************************************************)
(* The claim/renew/recover pattern shared by the backend's work queues     *)
(* (backend/src/services/cluster_work.rs and its ~20 users: sync_tasks,    *)
(* scan jobs, webhook deliveries, migration jobs, ...):                    *)
(*                                                                         *)
(*   Claim    FOR UPDATE SKIP LOCKED, status = in_progress, a fresh        *)
(*            claim_token, claim_expires_at = now + TTL                    *)
(*   Renew    UPDATE ... SET claim_expires_at WHERE claim_token = $t       *)
(*   Expire   the TTL passes without a renewal (a crash, or a live owner   *)
(*            that stalls), and the recovery sweep resets the row to       *)
(*            pending with no token                                        *)
(*   Effect   the work's side effect outside the database: an HTTP call    *)
(*            to a peer or a webhook, an object-store write, a scanner run *)
(*   Commit   UPDATE ... SET status = completed WHERE claim_token = $t     *)
(*                                                                         *)
(* What the pattern guarantees, and what it does not:                      *)
(*   FencedCommit, SingleCommit  hold: the token fences database writes.   *)
(*   EffectOnce                  fails: the effect is at-least-once.       *)
(*   NoEffectAfterCommit         fails: an owner whose claim lapsed can    *)
(*                               land its effect after a later owner has   *)
(*                               committed. A protocol whose correctness   *)
(*                               depends on the ORDER of effects (two      *)
(*                               writes of one external resource) must     *)
(*                               fence the effect at its receiver, or      *)
(*                               bound it in time; the token cannot.       *)
(*   Done                        holds: with a fair sweep and bounded      *)
(*                               stalls, every job ends committed.         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS Workers,
          MaxStall,     \* how many times a LIVE owner may outlive its TTL
          CheckBeforeEffect  \* TRUE: re-read the claim right before the effect

VARIABLES
    job,      \* [st |-> "pending" | "in_progress" | "completed", tok |-> Nat]
    wk,       \* [Workers -> [tok, pc]] pc: idle | claimed | checked | effected
    effects,  \* how many times the effect reached the outside
    lateEffect, \* TRUE once an effect lands after the job committed
    commits,  \* number of committed completions
    clock, stalls

vars == <<job, wk, effects, lateEffect, commits, clock, stalls>>

Idle == [tok |-> 0, pc |-> "idle"]

Init ==
    /\ job = [st |-> "pending", tok |-> 0]
    /\ wk = [w \in Workers |-> Idle]
    /\ effects = 0 /\ lateEffect = FALSE /\ commits = 0
    /\ clock = 1 /\ stalls = 0

Owns(w) == job.st = "in_progress" /\ job.tok = wk[w].tok

Claim(w) ==
    /\ wk[w].pc = "idle" /\ job.st = "pending"
    /\ job' = [st |-> "in_progress", tok |-> clock]
    /\ wk' = [wk EXCEPT ![w] = [tok |-> clock, pc |-> "claimed"]]
    /\ clock' = clock + 1
    /\ UNCHANGED <<effects, lateEffect, commits, stalls>>

\* With CheckBeforeEffect the owner re-reads its claim before the effect
\* and gives up if it is gone. The read and the send are two steps, so a
\* stall can still fall between them.
Check(w) ==
    /\ CheckBeforeEffect /\ wk[w].pc = "claimed"
    /\ wk' = [wk EXCEPT ![w] = IF Owns(w) THEN [@ EXCEPT !.pc = "checked"]
                                         ELSE Idle]
    /\ UNCHANGED <<job, effects, lateEffect, commits, clock, stalls>>

\* The side effect. Nothing on the receiving end checks the token.
Effect(w) ==
    /\ wk[w].pc = IF CheckBeforeEffect THEN "checked" ELSE "claimed"
    /\ wk' = [wk EXCEPT ![w].pc = "effected"]
    /\ effects' = effects + 1
    /\ lateEffect' = (lateEffect \/ job.st = "completed")
    /\ UNCHANGED <<job, commits, clock, stalls>>

Commit(w) ==
    /\ wk[w].pc = "effected"
    /\ IF Owns(w)
         THEN /\ job' = [st |-> "completed", tok |-> 0]
              /\ commits' = commits + 1
         ELSE UNCHANGED <<job, commits>>          \* claim lost: no write
    /\ wk' = [wk EXCEPT ![w] = Idle]
    /\ UNCHANGED <<effects, lateEffect, clock, stalls>>

OwnerAlive == \E w \in Workers : wk[w].pc # "idle" /\ wk[w].tok = job.tok

Crash(w) ==
    /\ wk[w].pc # "idle"
    /\ wk' = [wk EXCEPT ![w] = Idle]
    /\ UNCHANGED <<job, effects, lateEffect, commits, clock, stalls>>

\* The recovery sweep. A dead owner's row is always recovered; a live owner
\* stalls past its TTL at most MaxStall times.
Expire ==
    /\ job.st = "in_progress"
    /\ OwnerAlive => stalls < MaxStall
    /\ job' = [st |-> "pending", tok |-> 0]
    /\ stalls' = IF OwnerAlive THEN stalls + 1 ELSE stalls
    /\ UNCHANGED <<wk, effects, lateEffect, commits, clock>>

Next ==
    \/ \E w \in Workers : Claim(w) \/ Check(w) \/ Effect(w) \/ Commit(w)
    \/ Expire

\* Crashes are explored separately (a crash before the effect only delays
\* the job; one after it repeats the effect, as a stall does).
NextWithCrash == Next \/ \E w \in Workers : Crash(w)

Fairness ==
    /\ \A w \in Workers : /\ WF_vars(Claim(w)) /\ WF_vars(Check(w))
                         /\ WF_vars(Effect(w)) /\ WF_vars(Commit(w))
    /\ WF_vars(Expire /\ ~OwnerAlive)

Spec          == Init /\ [][Next]_vars /\ Fairness
SpecWithCrash == Init /\ [][NextWithCrash]_vars /\ Fairness

TypeOK ==
    /\ job.st \in {"pending", "in_progress", "completed"}
    /\ \A w \in Workers : wk[w].pc \in {"idle", "claimed", "checked", "effected"}

FencedCommit == commits <= 1            \* never completed twice
SingleCommit == job.st = "completed" => commits = 1
EffectOnce == effects <= 1
NoEffectAfterCommit == ~lateEffect
Done == <>(job.st = "completed")
=============================================================================
