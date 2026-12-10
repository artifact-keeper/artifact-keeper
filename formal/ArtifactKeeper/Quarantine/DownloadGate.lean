/-!
# Quarantine download gate

A model of `download_decision` and `admin_quarantine_allowed`
(`backend/crates/ak-gates/src/quarantine.rs`), which `download_gate` and
`check_download_allowed` (`backend/src/services/quarantine_service.rs`) turn
into HTTP answers, and of `status_after_scan` in that file.

Every theorem here also has a Kani harness that proves it on the Rust itself
(`formal/README.md`, "Theorems and their harnesses").

The gate reads `artifacts.quarantine_status` and `quarantine_until`. This file
proves what the gate guarantees about each kind of hold as time passes, and
that it fails closed: a status this build does not recognise blocks.

Paired Rust tests: `download_gate_props` in
`backend/src/services/quarantine_service.rs` checks the theorems as
properties, and `matches_the_vectors_generated_from_the_lean_model` replays
every answer in `formal/vectors/quarantine_download_gate.txt`, which
`lake exe ak-oracle emit quarantine_download_gate` generates from this model.
-/

namespace ArtifactKeeper.Quarantine.DownloadGate

/-- `artifacts.quarantine_status`. `cleared` stands for the values that carry no
hold: `released`, `clean`, `unscanned`, `flagged` and NULL. `unrecognised`
stands for every other value: a status a newer build writes during a rolling
upgrade, a different spelling, or a value written with the CHECK constraint
dropped. -/
inductive Status where
  | quarantined | rejected | cleared | unrecognised
  deriving DecidableEq, Repr

/-- Time as a number; only the order matters. -/
abbrev Time := Int

/-- `check_download_allowed`: `true` is `Ok(())`. -/
def downloadAllowed (status : Status) (expiry : Option Time) (now : Time) : Bool :=
  match status with
  | .quarantined =>
    match expiry with
    | some t => decide (t ≤ now)
    | none => false
  | .rejected => false
  | .cleared => true
  | .unrecognised => false

/-- A rejected artifact is never downloadable, whatever the clock or the
expiry column says. -/
theorem rejected_never_downloads (expiry : Option Time) (now : Time) :
    downloadAllowed .rejected expiry now = false := rfl

/-- A hold with no expiry (an administrator's quarantine, a scan-policy hold)
never lapses on its own. -/
theorem permanent_hold_never_lapses (now : Time) :
    downloadAllowed .quarantined none now = false := rfl

/-- A timed hold blocks for exactly its window. -/
theorem timed_hold_blocks_until_expiry (t now : Time) :
    downloadAllowed .quarantined (some t) now = false ↔ now < t := by
  simp [downloadAllowed, Int.not_le]

/-- Time only moves a timed hold one way: once it has lapsed it stays lapsed. -/
theorem lapsed_hold_stays_lapsed (t now later : Time) (hlater : now ≤ later)
    (h : downloadAllowed .quarantined (some t) now = true) :
    downloadAllowed .quarantined (some t) later = true := by
  simp [downloadAllowed] at *
  exact Int.le_trans h hlater

/-- `admin_quarantine_allowed`: an administrator may quarantine anything that
is not already rejected. -/
def adminQuarantineAllowed (current : Status) : Bool :=
  match current with
  | .rejected => false
  | _ => true

/-- The admin quarantine-now write: status `quarantined`, no expiry. -/
def adminQuarantine (current : Status) : Option (Status × Option Time) :=
  if adminQuarantineAllowed current then some (.quarantined, none) else none

/-- Quarantine-now never makes a blocked artifact downloadable: it is refused
on a rejection, and otherwise produces a permanent hold. -/
theorem admin_quarantine_always_blocks (current : Status) (now : Time)
    (result : Status × Option Time) (h : adminQuarantine current = some result) :
    downloadAllowed result.1 result.2 now = false := by
  unfold adminQuarantine at h
  split at h
  · cases h; rfl
  · cases h

/-- Quarantine-now cannot be used to turn a rejection into a hold that might
later be released. -/
theorem admin_quarantine_refused_on_rejection : adminQuarantine .rejected = none := rfl

/-! ## The gate fails closed

A status this build does not recognise blocks, whatever the clock or the
expiry column says. The gate used to let it through and relied on the CHECK
constraint to keep such values out of the column, the same situation as
`classify_scan_state` (#5715). -/

theorem unrecognised_status_blocks (expiry : Option Time) (now : Time) :
    downloadAllowed .unrecognised expiry now = false := rfl

/-- The only downloads are a status that carries no hold, or a timed
quarantine whose window has passed. -/
theorem downloads_only_when_cleared_or_lapsed (status : Status)
    (expiry : Option Time) (now : Time)
    (h : downloadAllowed status expiry now = true) :
    status = .cleared ∨ (status = .quarantined ∧ ∃ t, expiry = some t ∧ t ≤ now) := by
  cases status with
  | cleared => exact Or.inl rfl
  | rejected => simp [downloadAllowed] at h
  | unrecognised => simp [downloadAllowed] at h
  | quarantined =>
    cases expiry with
    | none => simp [downloadAllowed] at h
    | some t =>
      simp [downloadAllowed] at h
      exact Or.inr ⟨rfl, t, rfl, h⟩

end ArtifactKeeper.Quarantine.DownloadGate
