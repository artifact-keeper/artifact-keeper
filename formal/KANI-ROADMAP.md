# Roadmap: validate Artifact Keeper's decision logic with Kani

Draft of a sub-epic of #6821 that absorbs #6830, #6863 and #6836. Function
names, files and tiers for the unchecked items come from three read-only
surveys of `main` at 3c5cd217 and have not all been re-read; an item may turn
out to need a different shape when it is picked up. How to run the proofs and
what each one guarantees is in [README.md](README.md#kani-proofs).

## Summary

Kani checks a Rust function against every input, so a proof is about the code
that ships and not about a copy of it. This epic moves the backend's pure
decision functions into `backend/crates/ak-gates`, a crate with no
dependencies, and gives each one a harness that states its guarantee.

It covers one class of defect from #6821: a decision rule that is wrong inside
one function, including integer overflow and boundary mistakes. It does not
cover a route that forgets to call the rule (#6826, #6862), rules that go
wrong over time or across replicas (#6834, #6837, #6868), or parsers of
untrusted input (#6829). #6827 and #6869 were closed on 2026-12-21 as
duplicates.

The Maven version sort is proved outside this epic (#7429): Kani harnesses on
the backend's own source file in `formal/kani/maven-order`, and experimental
Rattle proofs about a model in `formal/rattle`. Both run in
`.github/workflows/formal.yml`.

The surveys found 84 candidate functions: about 28 that can take a harness as
they are, about 40 that need a small refactor first, and the rest better
served by property tests or fuzzing.

## Rules for every item

The rules of #6821 apply (disclosure, results are output too, a check counts
once it has been seen to fail). In addition:

- A function moves into `ak-gates` only if it is pure: plain values in, a
  plain value out. The backend keeps a thin wrapper that gathers inputs and
  turns the answer into an HTTP error.
- Every harness has `#[kani::unwind]`, at least one `kani::cover!`, and a
  comment on every `kani::assume` (`scripts/ci/check-kani-harnesses.py`).
- Every harness lands with a mutant in `scripts/ci/kani-mutants.py` that it
  kills.
- A status or action compared as a string becomes a typed enum with an
  `Unknown` variant before it is proved, as `QuarantineStatus` was (#6824).
- The Kani job is meant to stay under 5 minutes. Its last run (2026-12-10,
  branch `kani/parallel-mutants`) took about 9: four and a half for the
  harnesses and as long for the mutants. A harness that takes more than 30
  seconds needs a stated reason.
- A Lean model is retired when each of its theorems has a named harness.

## Work, in order

Status as of 2026-12-29. Each phase is one branch, stacked on the one before.
The stack has been rebased onto `main`; its last branch is
`kani/parallel-mutants`.

### K0: foundations and the download gate (branch `kani/download-gate`)
- [x] `ak-gates` crate; `QuarantineStatus`, `download_decision`, `admin_quarantine_allowed` moved into it
- [x] 10 harnesses covering all 8 theorems of `Quarantine/DownloadGate.lean`, plus exact decoding of the status column
- [x] `kani-mutants.py`, `check-kani-harnesses.py`, `.github/workflows/kani.yml`
- [x] `formal/README.md`: which tool for which guarantee, and the theorem-to-harness table
- [x] `check-fail-open.py` scans `ak-gates` as well, with no baseline entries; its tests and proofs are left out
- [x] The mutants run in parallel on private copies of the crate, and the harnesses four at a time (branch `kani/parallel-mutants`)
- [ ] Decide: retire `Quarantine/DownloadGate.lean` and its oracle vectors, or keep both for now

### K1: the rest of the scan, quarantine and age-gate core (branch `kani/scan-gates`; #6830, #6863)
- [x] `status_after_scan`, composed with `download_decision`: findings never download
- [x] `classify_scan_state`, `classify_gated_scan_state`, `any_scanner_failed` over a typed scan-row status, bounded at four rows
- [x] `block_unscanned_violated`, `block_uncataloged_violated`, `ScanState::is_unscanned`, `post_scan_gates`, the CVE rule's scan-state check
- [x] `decide_age_gate_check` over a typed review status
- [x] `AgeGatePolicy::is_relaxed_by`, `require_may_relax_review`
- [ ] `review_identity_match`, and the copy of the age-gate rule in `classify_versions_for_metadata_listing`: one rule, shared with the proved `decide_age_gate_check` [backend-touch]
- [ ] File coverage of an age-gate approval: which files of a version a manual approval speaks for (`approval_predates_file`) [backend-touch]
- [ ] The per-version file-hold state machine in `quarantine_service.rs` (`other_file_after`) [backend-touch]
- [ ] `post_scan_status_decision` in `scanner_service.rs` over a typed status [backend-touch]
- [x] `classify_hold_source` over a typed hold source (branch `kani/holds`)
- [x] `quarantine_until`, `quarantine_until_from_release`: no overflow for any configured duration (branch `kani/holds`)

### K2: access decisions (branch `kani/access-gates`)
- [x] `read_baseline`; `tree_access_allowed` proved equal to it; `should_allow_repo_access`
- [x] `sync_tenant_access_allowed`, `project_admin_allowed`, `require_unscoped_admin`, `build_mutation_allowed`, `member_mutation_admin_allowed`
- [x] One `effective_admin(owner_is_admin, scope_grants_admin, restricted)` in `ak-gates`, used by `with_scope_gated_admin`; `mutate_as_admin` on `unscoped_admin_allowed`; `visibility_for_auth` on `list_visibility` (branch `kani/effective-admin`). Proved: a repository-restricted credential is never an effective admin and never lists everything.
- [ ] The remaining tenant gates and `require_public_visibility_allowed`
- [x] `AccessScope::grants`, `intersect_token_scope`, `mint_repo_ceiling` (module `scope`, branch `kani/token-scope`); the list proofs hold for restrictions of up to two ids
- [x] `guest_access_policy::resolve` and `fallback_after_read_failure`; `token_expiry_policy::validate`, `resolve_expiry` and `cap_access_expiry` (module `policy`, branch `kani/policies`)
- [ ] ACL short-circuits (`public_read_satisfies_acl`, `authenticated_read_satisfies_acl`) once the action is an enum [backend-touch]

### K3: numeric and bounds logic (#6836)
- [x] Outbound-address checks: `is_blocked_ipv4`, `is_blocked_ipv6` as a classification with the allow decision passed in; `ipv4_in_prefix`, `ipv6_in_prefix` (on branch `kani/access-gates`)
- [ ] `CidrRange::contains`
- [x] `upload_session_body_limit`, `copy_part_ranges` (branch `kani/bounds`)
- [x] `download_range_header`, S3 `byte_range`, `adaptive_part_size`, GCS `content_range` (branch `kani/ranges`)
- [ ] The window logic of both `parse_byte_range` functions, split from the number parsing [backend-touch]
- [x] `safetensors_header_len` (branch `kani/bounds`)
- [ ] `layout_issue`, `ByteBudget::permits_for`, `metadata_sub_budget_bytes`
- [x] `compute_security_score`, now computed without overflow (branch `kani/bounds`)
- [x] `Grade::from_score`, proved together with the score: a critical finding never grades A (branch `kani/grades`)
- [ ] `Severity::meets_threshold`, once `Severity` can live in `ak-gates` without serde
- [x] `Pagination::clamp_offset` (branch `kani/bounds`)
- [x] Every production handler that computed `(page - 1) * per_page` by hand moved onto `offset_for`, `page_offset_within` or `page_offset_i64` (branch `kani/paging`, #7004)
- [ ] Timing: `apply_jitter`, `webhook_endpoint_backoff_base_secs`, `CircuitSettings::open_period`, `rescan_cooldown_remaining`

### K4: proxy and lifecycle decisions
- [ ] `upstream_candidate_indices` over a bounded member list
- [ ] `classify_cache_probe`, `classify_streaming_cache_probe`, `classify_local_fetch_failure`, `classify_streaming_local`, `classify_streaming_upstream`, `classify_stream_upstream` over a typed error class in place of `AppError` and `Response` [backend-touch]
- [ ] `fold_attestation_facts`; `select_prunable`, `select_size_quota_evictions` over a bounded list
- [ ] Circuit breakers: a pure state-step function extracted from `admit`/`record` [backend-touch]

### K5: consolidation
- [ ] One CVE-threshold function behind the download policy SQL, `evaluate_cve_thresholds` and `check_cve_severity`, with a harness that they agree [backend-touch]
- [ ] Typed curation action and default stance (`curation_verdict`, `default_decision`) [backend-touch]
- [ ] `cargo kani autoharness` over `ak-gates` for panic and overflow freedom of every function in it
- [ ] Function contracts (`requires`/`ensures`) on the functions other proofs call
- [ ] Retire each Lean model whose theorems are all covered

## Rough size

The items that take a harness as they are go quickly: writing and checking
the proofs for a phase is hours. What takes the time is the [backend-touch]
items, each a small refactor of production code with its own review, and
getting each branch through CI and review. No measured estimate yet.

## Not planned, with reasons

- **CSRF contract, ticket paths, scope strings, globs, version ordering:**
  string matching. Property tests and the Lean vectors stay.
- **`resolve_members_two_phase`, `gate_through_memo`, the async wrappers
  (`require_visible`, `authorize_tree_read`, `can_assign_to_project`):** async
  or database-bound. Prove the extracted cores; the Lean models and #6834
  cover the rest.
- **Unbounded collections:** a proof over a list is for lists up to a stated
  length. Where the guarantee must hold at any length, keep the Lean model.
- **VeriFast, Verus:** as in #6821.
