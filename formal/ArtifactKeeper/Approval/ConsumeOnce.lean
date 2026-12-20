/-!
# Promotion approval: consumed at most once

A model of `classify_approval_consume` and the statements around it in
`backend/src/api/handlers/approval.rs`: `try_consume_approval` (the
`UPDATE ... WHERE id = (SELECT ... FOR UPDATE SKIP LOCKED)` claim used by the
/promote routes through `require_and_consume_approval`), `approve_promotion`
and `reject_promotion`.

Each SQL statement is atomic. As first written neither review handler was:
`approve_promotion` read `status`, checked it was `pending`
(`check_reviewable`), copied the artifact, inserted it into the target, and
only then wrote `status = 'approved', consumed_at = NOW()` with no status
guard; `reject_promotion` read `status`, checked it, then wrote
`status = 'rejected'`, also with no status guard. The model of those handlers
(`step`) splits each into a check step and a write step that other requests
can interleave with, and keeps the counterexamples:
* a reject that has already answered 200 can be followed by the promotion it
  rejected (`original_reject_then_promote`);
* a promotion can execute and the row still end up `rejected`
  (`original_promoted_but_recorded_rejected`);
* two approvals racing both execute the copy (`original_double_approve`).

The handlers now claim the request with one guarded statement
(`stepFixed`). `approve_promotion` runs its policy checks and copies the
bytes, then opens one short transaction that runs
`UPDATE ... SET status = 'approved', consumed_at = NOW() WHERE id = $1 AND
status = 'pending'`, re-reads the source's holds `FOR SHARE`, inserts the
promoted row and its history, and commits; a refusal or failure drops the
transaction, which rolls the claim back, and the copied objects are
journalled for storage GC. The checks and the copy change no row, so they
are not steps of the model: an approve that loses the claim after copying
answers 409 like one that lost it before. `reject_promotion` reads the
approval's two repository ids (which never change) for its access checks, then
runs one `UPDATE ... SET status = 'rejected' WHERE id = $1 AND status = 'pending'`.
While an approve's claim is uncommitted it holds the row lock: a concurrent
guarded UPDATE waits for it and then runs against the committed row (no
longer pending) or, after a rollback, the original one, and the /promote
claim skips the locked row. The model writes the claim as a step that takes
the row (`claim := some i`), the commit as `approveExec`, the rollback as
`approveAbort`, and lets no other statement act while the row is taken; a
statement that waits is the same as one scheduled after the release, and
every schedule is covered. Proved (`fixed_safe`): over any interleaving,
nothing is promoted after a reject answered, a rejected row was never
promoted, and a row is promoted at most once.

Also proved: the /promote claim is single use, bound to the exact
`(artifact, source, target)` triple, and refuses pending and rejected rows;
there is no expiry: an approved, unconsumed row (only rows approved before
migration 137 are in that state) stays consumable forever.

Paired Rust tests: `test_reject_racing_an_approve_in_flight_is_refused_formal`
and `test_two_approves_racing_promote_once_formal` in
`backend/src/api/handlers/approval.rs`.
-/

namespace ArtifactKeeper.Approval.ConsumeOnce

/-- `ApprovalConsumeOutcome`. -/
inductive Outcome where
  | ready | pending | absent
  deriving DecidableEq, Repr

/-- `classify_approval_consume`, as written. -/
def classifyApprovalConsume (approvedUnconsumed pending : Int) : Outcome :=
  if approvedUnconsumed > 0 then .ready
  else if pending > 0 then .pending
  else .absent

/-- The 409 that `require_and_consume_approval` builds is never `Ready`: it
passes `0`, so an unclaimed row always maps to pending or absent. -/
theorem consume_miss_never_ready (p : Int) : classifyApprovalConsume 0 p ≠ .ready := by
  unfold classifyApprovalConsume
  have : ¬ ((0 : Int) > 0) := by omega
  simp only [this, ite_false]
  split <;> simp

/-- `promotion_approvals.status` (the CHECK in migration 054). -/
inductive Status where
  | pending | approved | rejected
  deriving DecidableEq, Repr

/-- The `(artifact_id, source_repo_id, target_repo_id)` an approval is for. -/
structure Pair where
  artifact : Nat
  source : Nat
  target : Nat
  deriving DecidableEq, Repr

/-- One `promotion_approvals` row, plus what has happened to it. -/
structure Row where
  pair : Pair
  status : Status
  consumed : Bool
  /-- Promotions executed on the strength of this row (byte copy + insert). -/
  promotions : Nat
  deriving DecidableEq, Repr

/-- `try_consume_approval` on a single row: one atomic statement. Returns the
new row and `rows_affected = 1`. Note the caller's identity is not an input:
whoever reaches the /promote route for this pair can spend it. -/
def tryConsume (r : Row) (p : Pair) : Row × Bool :=
  if r.pair = p ∧ r.status = .approved ∧ r.consumed = false then
    ({ r with consumed := true, promotions := r.promotions + 1 }, true)
  else (r, false)

/-- The claim only ever succeeds for its own pair on an approved, unspent row. -/
theorem consume_requires_pair_and_approval (r : Row) (p : Pair)
    (h : (tryConsume r p).2 = true) :
    r.pair = p ∧ r.status = .approved ∧ r.consumed = false := by
  unfold tryConsume at h
  split at h
  · assumption
  · cases h

/-- Over any sequence of /promote claims, a row is spent at most once. -/
def consumeRun : Row → List Pair → Row
  | r, [] => r
  | r, p :: ps => consumeRun (tryConsume r p).1 ps

theorem consume_run_at_most_once (r : Row) (ps : List Pair) :
    (consumeRun r ps).promotions ≤ r.promotions + (if r.consumed then 0 else 1) := by
  induction ps generalizing r with
  | nil => simp only [consumeRun]; split <;> omega
  | cons p ps ih =>
    simp only [consumeRun]
    have hih := ih (tryConsume r p).1
    by_cases hc : r.pair = p ∧ r.status = .approved ∧ r.consumed = false
    · have ht : tryConsume r p =
          ({ r with consumed := true, promotions := r.promotions + 1 }, true) := by
        simp [tryConsume, hc]
      rw [ht] at hih ⊢
      simp only [hc.2.2] at hih ⊢
      simpa using hih
    · have ht : tryConsume r p = (r, false) := by simp [tryConsume, hc]
      rw [ht] at hih ⊢
      exact hih

/-- A pending or rejected row is never spent by /promote. -/
theorem consume_refuses_unapproved (r : Row) (ps : List Pair) (h : r.status ≠ .approved) :
    consumeRun r ps = r := by
  induction ps generalizing r with
  | nil => rfl
  | cons p ps ih =>
    simp only [consumeRun]
    have : tryConsume r p = (r, false) := by
      unfold tryConsume; simp [h]
    rw [this]; exact ih r h

/-- No expiry exists: nothing in the row's state is time, so an approved,
unconsumed row is consumable however much time passes. -/
theorem approved_never_expires (r : Row) (p : Pair)
    (hp : r.pair = p) (ha : r.status = .approved) (hc : r.consumed = false) :
    (tryConsume r p).2 = true := by
  simp [tryConsume, hp, ha, hc]

/-! ## Concurrent review handlers -/

/-- One step of the system. `i` names an in-flight handler request. -/
inductive Step where
  /-- `approve_promotion`: as first written, SELECT status +
  `check_reviewable`; now, the guarded claim. -/
  | approveCheck (i : Nat)
  /-- `approve_promotion`: copy + INSERT + the write of `approved`, consumed
  (now: the commit of the claim's transaction). -/
  | approveExec (i : Nat)
  /-- `approve_promotion` refuses or fails after its check (a policy
  violation, a held source, a storage error); now, the rollback of the claim. -/
  | approveAbort (i : Nat)
  /-- `reject_promotion`: SELECT status + `check_reviewable` (as first
  written; the guarded reject has no separate check). -/
  | rejectCheck (i : Nat)
  /-- `reject_promotion`: UPDATE status='rejected' (answers 200). -/
  | rejectWrite (i : Nat)
  /-- A /promote claim for the row's own pair. -/
  | consume
  deriving DecidableEq, Repr

structure Sys where
  row : Row
  /-- Requests whose check step passed (the handlers as first written). -/
  passed : List Nat
  /-- The approve whose uncommitted claim holds the row (the fixed handlers). -/
  claim : Option Nat
  /-- Rejects that have completed (answered 200). -/
  rejectsDone : Nat
  /-- Promotions executed after some reject had answered 200. -/
  promotedAfterReject : Nat
  deriving Repr

def promote (s : Sys) : Sys :=
  { s with row := { s.row with promotions := s.row.promotions + 1 },
           promotedAfterReject :=
             s.promotedAfterReject + (if s.rejectsDone > 0 then 1 else 0) }

/-- A /promote claim. -/
def consumeStep (s : Sys) : Sys :=
  let (r, ok) := tryConsume s.row s.row.pair
  if ok then
    let s := promote s
    { s with row := { s.row with consumed := true } }
  else { s with row := r }

/-- The handlers as first written. -/
def step (s : Sys) : Step → Sys
  | .approveCheck i =>
    if s.row.status = .pending then { s with passed := i :: s.passed } else s
  | .approveExec i =>
    if i ∈ s.passed then
      let s := promote s
      { s with row := { s.row with status := .approved, consumed := true } }
    else s
  | .approveAbort _ => s
  | .rejectCheck i =>
    if s.row.status = .pending then { s with passed := i :: s.passed } else s
  | .rejectWrite i =>
    if i ∈ s.passed then
      { s with row := { s.row with status := .rejected }, rejectsDone := s.rejectsDone + 1 }
    else s
  | .consume => consumeStep s

def run (s : Sys) : List Step → Sys
  | [] => s
  | x :: xs => run (step s x) xs

/-- A freshly requested row. -/
def fresh : Sys :=
  { row := { pair := ⟨1, 2, 3⟩, status := .pending, consumed := false, promotions := 0 },
    passed := [], claim := none, rejectsDone := 0, promotedAfterReject := 0 }

/-- Counterexample, as first written: admin B's reject completes (200, row
`rejected`), then admin A's approve, which checked `pending` before the
reject, copies the artifact into the release repository and overwrites the
status with `approved`. -/
theorem original_reject_then_promote :
    let s := run fresh [.approveCheck 0, .rejectCheck 1, .rejectWrite 1, .approveExec 0]
    s.promotedAfterReject = 1 ∧ s.row.status = .approved := by decide

/-- Counterexample, as first written: the approve executes the promotion, and
a reject that checked before it lands last: the artifact is in the target, the
row (and the history endpoint) says `rejected`. -/
theorem original_promoted_but_recorded_rejected :
    let s := run fresh [.approveCheck 0, .rejectCheck 1, .approveExec 0, .rejectWrite 1]
    s.row.promotions = 1 ∧ s.row.status = .rejected := by decide

/-- Counterexample, as first written: two approves racing both execute the
copy. -/
theorem original_double_approve :
    (run fresh [.approveCheck 0, .approveCheck 1, .approveExec 0, .approveExec 1]).row.promotions
      = 2 := by decide

/-- Rows requested after migration 137 are never spent through /promote: the
approve path stamps `consumed_at` in the same statement that sets `approved`,
so `Ready` is reachable only from rows approved before that migration. -/
theorem consume_unreachable_from_fresh :
    (run fresh [.approveCheck 0, .approveExec 0, .consume, .consume]).row.promotions = 1 := by
  decide

/-! ## The guarded claim -/

/-- The handlers as they are: each review claims the row with one guarded
statement before any side effect, and acts only if it updated the row. -/
def stepFixed (s : Sys) : Step → Sys
  | .approveCheck i =>
    if s.claim = none ∧ s.row.status = .pending then { s with claim := some i } else s
  | .approveExec i =>
    if s.claim = some i then
      let s := promote s
      { s with row := { s.row with status := .approved, consumed := true }, claim := none }
    else s
  | .approveAbort i =>
    if s.claim = some i then { s with claim := none } else s
  | .rejectCheck _ => s
  | .rejectWrite _ =>
    if s.claim = none ∧ s.row.status = .pending then
      { s with row := { s.row with status := .rejected }, rejectsDone := s.rejectsDone + 1 }
    else s
  | .consume => if s.claim = none then consumeStep s else s

def runFixed (s : Sys) : List Step → Sys
  | [] => s
  | x :: xs => runFixed (stepFixed s x) xs

/-- The invariant the fix keeps. -/
def Good (s : Sys) : Prop :=
  s.promotedAfterReject = 0 ∧
  (s.row.status = .pending → s.row.promotions = 0 ∧ s.rejectsDone = 0 ∧ s.row.consumed = false) ∧
  (s.row.status = .rejected → s.row.promotions = 0) ∧
  (s.row.status = .approved → s.rejectsDone = 0 ∧ s.row.promotions ≤ 1 ∧
     (s.row.consumed = false → s.row.promotions = 0)) ∧
  (s.claim ≠ none → s.row.status = .pending)

theorem good_consume (s : Sys) (h : Good s) : Good (consumeStep s) := by
  obtain ⟨h0, hp, hr, ha, hc⟩ := h
  by_cases hcs : s.row.status = .approved ∧ s.row.consumed = false
  · obtain ⟨hs, hcon⟩ := hcs
    have ht : tryConsume s.row s.row.pair =
        ({ s.row with consumed := true, promotions := s.row.promotions + 1 }, true) := by
      simp [tryConsume, hs, hcon]
    obtain ⟨h1, _, h3⟩ := ha hs
    have h4 := h3 hcon
    have hcl : s.claim = none := by
      cases hcl : s.claim with
      | none => rfl
      | some _ =>
        have := hc (by rw [hcl]; simp)
        rw [hs] at this
        cases this
    simp [consumeStep, ht, Good, promote, hs, h0, h1, h4, hcl]
  · have ht : tryConsume s.row s.row.pair = (s.row, false) := by
      unfold tryConsume
      split
      · rename_i hh; exact absurd ⟨hh.2.1, hh.2.2⟩ hcs
      · rfl
    simp only [consumeStep, ht]
    exact ⟨h0, hp, hr, ha, hc⟩

theorem good_step (s : Sys) (x : Step) (h : Good s) : Good (stepFixed s x) := by
  have hg := h
  obtain ⟨h0, hp, hr, ha, hc⟩ := h
  cases x with
  | rejectCheck _ => exact hg
  | approveCheck i =>
    simp only [stepFixed]
    split
    · rename_i hcl
      exact ⟨h0, hp, hr, ha, fun _ => hcl.2⟩
    · exact hg
  | approveExec i =>
    simp only [stepFixed]
    split
    · rename_i hcl
      have hpend := hc (by rw [hcl]; simp)
      obtain ⟨h1, h2, _⟩ := hp hpend
      simp [Good, promote, h0, h1, h2]
    · exact hg
  | approveAbort i =>
    simp only [stepFixed]
    split
    · exact ⟨h0, hp, hr, ha, fun h => absurd rfl h⟩
    · exact hg
  | rejectWrite _ =>
    simp only [stepFixed]
    split
    · rename_i hcl
      obtain ⟨h1, _, _⟩ := hp hcl.2
      simp [Good, h0, h1, hcl.1]
    · exact hg
  | consume =>
    simp only [stepFixed]
    split
    · exact good_consume s hg
    · exact hg

theorem good_run (s : Sys) (xs : List Step) (h : Good s) : Good (runFixed s xs) := by
  induction xs generalizing s with
  | nil => exact h
  | cons x xs ih => exact ih _ (good_step s x h)

/-- With the guarded claim, over any interleaving of approves (claimed,
committed or rolled back), rejects and /promote claims: nothing is promoted
after a reject answered, a rejected row was never promoted, and a row is
promoted at most once. -/
theorem fixed_safe (xs : List Step) :
    let s := runFixed fresh xs
    s.promotedAfterReject = 0 ∧ (s.row.status = .rejected → s.row.promotions = 0) ∧
      s.row.promotions ≤ 1 := by
  have hg := good_run fresh xs (by simp [Good, fresh])
  obtain ⟨h0, hp, hr, ha, _⟩ := hg
  refine ⟨h0, hr, ?_⟩
  cases hs : (runFixed fresh xs).row.status with
  | pending => have := (hp hs).1; omega
  | rejected => have := hr hs; omega
  | approved => exact (ha hs).2.1

/-- The schedules of the counterexamples, under the guarded claim: the
reject that answered is not followed by a promotion, the row that was
promoted says `approved`, and the second approve does nothing. -/
theorem fixed_counterexample_schedules :
    (runFixed fresh [.approveCheck 0, .rejectCheck 1, .rejectWrite 1, .approveExec 0]).row.promotions
      = 1 ∧
    (runFixed fresh [.approveCheck 0, .rejectCheck 1, .rejectWrite 1, .approveExec 0]).rejectsDone
      = 0 ∧
    (runFixed fresh [.approveCheck 0, .rejectCheck 1, .approveExec 0, .rejectWrite 1]).row.status
      = .approved ∧
    (runFixed fresh [.approveCheck 0, .approveCheck 1, .approveExec 0, .approveExec 1]).row.promotions
      = 1 := by
  decide

/-- A rolled-back approve leaves the request open: a later reject still
lands. -/
theorem fixed_abort_then_reject :
    let s := runFixed fresh [.approveCheck 0, .approveAbort 0, .rejectWrite 1]
    s.row.status = .rejected ∧ s.row.promotions = 0 := by
  decide

end ArtifactKeeper.Approval.ConsumeOnce
