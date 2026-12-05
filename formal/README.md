# Formal models

Small Lean 4 models of the backend's pure decision rules, with machine-checked
proofs of the guarantees those rules are meant to give.

A model here is a hand-written copy of one Rust function, not a translation of
it. A proof says the *rule* is sound; it does not say the Rust still matches the
rule. Each model therefore names the exact Rust it mirrors, and should be
re-read whenever that Rust changes.

## Layout

```
formal/
  lakefile.toml               Lake package (no dependencies, no Mathlib)
  lean-toolchain              pinned Lean version
  ArtifactKeeper.lean         root: imports every model
  ArtifactKeeper/<Area>/<Rule>.lean
```

`<Area>` follows the backend's own grouping (`Scan`, `Auth`, `Storage`, ...).

## Models

| Model | Mirrors | Result |
|---|---|---|
| `AgeGate/CheckDecision.lean` | `decide_age_gate_check` (`backend/src/services/age_gate_service.rs`) | A version is served exactly when it is not rejected and either meets the threshold or carries a manual approval the current policy still honours. A rejection always blocks; below the threshold an automatic approval, or one bound to another identity, never serves. |
| `AgeGate/PolicyRelaxation.lean` | `AgeGatePolicy::is_relaxed_by` (`backend/src/services/age_gate_service.rs`) | Holds over time: any run of individually allowed changes to an enabled gate leaves it enabled, in the same mode, with a minimum age that never drops. |
| `Approval/ConsumeOnce.lean` | `classify_approval_consume`, `try_consume_approval`, `approve_promotion`, `reject_promotion` (`backend/src/api/handlers/approval.rs`) | The /promote claim is single use, bound to its (artifact, source, target) and refuses pending and rejected rows. As first written the review handlers checked `pending` and wrote without a guard, so a reject that answered could be followed by the promotion it rejected, a promoted row could end `rejected`, and two approves both copied (counterexamples kept). With the guarded claim, taken in the transaction that records the promotion and held until it commits, none of these happens over any interleaving (proved). Approvals have no expiry. |
| `Auth/MintRepoCeiling.lean` | `AuthExtension::mint_repo_ceiling` (`backend/src/api/middleware/auth.rs`) and `AccessScope::grants` (`backend/src/models/access_scope.rs`) | Holds over time: through any chain of mints, a token reaches only repositories the original credential reached. Shows the empty-allowlist refusal is load-bearing: without it, "restricted to nothing" mints "unrestricted". |
| `Curation/RuleEvaluation.lean` | `CurationService::evaluate_rules` (`backend/src/services/curation_service.rs`) | First-match evaluation shared by PyPI, npm, conda and every curated format: the first applicable rule decides, rules below a matching block cannot unblock, and no applicable rule gives the default. States the cost of skipping undecidable rules: a constraint that blocks every version still admits a request that names no version. |
| `Proxy/MemberWalk.lean` | `classify_cache_probe`, `classify_streaming_cache_probe`, `classify_local_fetch_failure`, `classify_streaming_local`, `classify_stream_upstream`, `classify_streaming_upstream`, `upstream_candidate_indices`, `resolve_members_two_phase` (`backend/src/api/handlers/proxy_helpers.rs`) | A member that stops the walk makes every member below it irrelevant; a Local policy block and a Remote's held cache entry always stop it, whatever the member's breaker and deadline; the streaming and buffered classifiers agree on every upstream error and every probe whose headers build. As first written a held cache entry went to Pass 2, where an open download breaker or a missed deadline answered `Unavailable` and the default walk served a lower member's copy (counterexample kept); with the hold terminal but the held member still behind its breaker, an outage answered 503 instead of the hold (counterexample kept). The held member is now asked without its breaker or deadline, so the hold answers (proved). |
| `Proxy/OriginGateMemo.lean` | `gate_through_memo` and its by-id and by-key callers (`backend/src/services/proxy_service.rs`), scoped in `maven_remote_stream` (`backend/src/api/handlers/maven.rs`) | Holds over the gate calls in one memo scope, with policies that may change part-way: a caller by id is allowed only by its own evaluation or an earlier one for the same Remote; nothing is allowed when no evaluation allows; the memo never evaluates more often; with steady policies callers by id get their own answers. For the Maven jar GET's scope, what is served is decided by the content fetch's own evaluation, and the sidecar read can differ only on an allowed jar. Records both differences: a deny written mid-scope, and the key re-pointed to another Remote, which change only the checksum header there. Liveness is not modelled. |
| `Quarantine/DownloadGate.lean` | `download_gate` (and `check_download_allowed`, which decodes the text column to it), `admin_quarantine_allowed` (`backend/src/services/quarantine_service.rs`) | A rejection never downloads; a hold with no expiry never lapses; a timed hold blocks for exactly its window and, once lapsed, stays lapsed; quarantine-now always blocks and is refused on a rejection. An unrecognised status (`QuarantineStatus::Unknown`) is refused with a 409, whatever its expiry: an artifact downloads only when its status is NULL, carries no hold, or is a timed hold that has lapsed. |
| `Scan/ScanState.lean` | `classify_scan_state` and `ScanState::is_unscanned` (`backend/src/services/scan_state.rs`) | The original fall-through passes a row with an unrecognised status (counterexample included). With the fall-through closed, the gate is passed exactly when a scan completed or every row is "not applicable". |

## Oracle vectors

A proof says a rule is sound; it does not say the Rust still matches the
rule. Where a model's decision is a computable function, the Rust test can be
checked against the model's own answers instead of a hand-written copy of
them:

```bash
cd formal && lake exe ak-oracle emit quarantine_download_gate
```

`Oracle.lean` builds the `ak-oracle` executable, and each model gets a codec in
`ArtifactKeeper/Oracle/<Model>.lean` that only parses an input line, calls the
model, and prints the answer, plus the list of cases to emit (exhaustive up to
a bound that reaches every case the model distinguishes). The output is
committed under `vectors/<model>.txt`, and the paired Rust test reads it with
`include_str!` and replays every line through the real code, so the Rust jobs
need no Lean toolchain.

The vectors are never edited by hand. The Lean job regenerates them and fails
on any difference. When the Rust test disagrees with a vector, either the Rust
change was unintended (fix the Rust) or the rule is meant to change (change the
model, re-prove it, regenerate the vectors in the same change).

| Model | Vectors | Paired Rust test |
|---|---|---|
| `Quarantine/DownloadGate.lean` | `vectors/quarantine_download_gate.txt` | `matches_the_vectors_generated_from_the_lean_model` in `backend/src/services/quarantine_service.rs` |

## Checking

```bash
brew install elan-init        # once; elan reads lean-toolchain
cd formal && lake build --wfail
```

`--wfail` turns warnings into errors, so a proof left as `sorry` fails the build.

CI runs the same command in `.github/workflows/formal.yml` whenever `formal/`
changes.

## Adding a model

1. Pick a rule that is already a pure function (no database, no I/O).
2. Copy it branch for branch into `ArtifactKeeper/<Area>/<Rule>.lean`; say in
   the module doc comment which Rust function and file it mirrors.
3. State the guarantee the rule exists for as a theorem and prove it.
4. If the guarantee is false, keep the counterexample as a theorem (`by decide`)
   rather than weakening the statement, then model the fix and prove that.
5. Pair it with a Rust test that checks the same statements on the real code
   (usually a property test), and name that test in the model's doc comment.
   The Lean job runs only when `formal/` changes, so the paired test is what
   fails when the Rust drifts from the model.
6. Add the import to `ArtifactKeeper.lean` and a row to the table above.
