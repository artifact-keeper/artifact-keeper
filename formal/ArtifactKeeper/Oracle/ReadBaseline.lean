import ArtifactKeeper.Auth.ReadBaseline

/-!
Wire codec and case enumeration for the `Auth.ReadBaseline` oracle. No model
logic lives here: `answer` parses a line, calls the model, prints the result.

  baseline <caller> <visibility>   =>  allow | hidden | if-granted | if-anonymous-rule

  caller       `anon`, or `<reads><inScope><isAdmin>` as three `0`/`1` digits
  visibility   public | internal | private

The Rust test builds the `ReadCaller` each line names and calls
`read_baseline`.
-/
namespace ArtifactKeeper.Oracle.ReadBaseline
open ArtifactKeeper.Auth.ReadBaseline

def parseVis : String → Option Visibility
  | "public" => some .open | "internal" => some .internal | "private" => some .closed
  | _ => none
def fmtVis : Visibility → String
  | .open => "public" | .internal => "internal" | .closed => "private"

def parseBit : Char → Option Bool
  | '0' => some false | '1' => some true | _ => none
def fmtBit (b : Bool) : String := if b then "1" else "0"

def parseCaller (s : String) : Option (Option Caller) :=
  if s == "anon" then some none
  else
    match s.toList with
    | [r, i, a] =>
      match parseBit r, parseBit i, parseBit a with
      | some r, some i, some a => some (some ⟨r, i, a⟩)
      | _, _, _ => none
    | _ => none
def fmtCaller : Option Caller → String
  | none => "anon"
  | some c => fmtBit c.reads ++ fmtBit c.inScope ++ fmtBit c.isAdmin

def fmtBaseline : Baseline → String
  | .allow => "allow" | .hidden => "hidden" | .ifGranted => "if-granted"
  | .ifAnonymousRule => "if-anonymous-rule"

/-- One input line ↦ the model's answer. -/
def answer : List String → String
  | ["baseline", c, v] =>
    match parseCaller c, parseVis v with
    | some caller, some vis => fmtBaseline (readBaseline caller vis)
    | _, _ => "BADARGS"
  | _ => "BADARGS"

def bools : List Bool := [false, true]

/-- Exhaustive: every caller (anonymous and all eight authenticated ones) on
every visibility. -/
def cases : List String :=
  let callers : List (Option Caller) :=
    none :: (bools.flatMap fun r => bools.flatMap fun i => bools.map fun a => some ⟨r, i, a⟩)
  let viss : List Visibility := [.open, .internal, .closed]
  callers.flatMap fun c => viss.map fun v => s!"baseline {fmtCaller c} {fmtVis v}"

end ArtifactKeeper.Oracle.ReadBaseline
