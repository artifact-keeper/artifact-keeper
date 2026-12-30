# Formal models

Small Lean 4 models of the backend's pure decision rules, with machine-checked
proofs of the guarantees those rules are meant to give.

A model here is a hand-written copy of one Rust function, not a translation of
it. A proof says the *rule* is sound; it does not say the Rust still matches the
rule. Each model therefore names the exact Rust it mirrors, and should be
re-read whenever that Rust changes.

Protocols whose correctness depends on how concurrent workers, replicas and
requests interleave (claims and leases, sync queues, delete ordering) are
modelled in TLA+ instead, under [`tla/`](tla/README.md), and checked with
`tla/check.sh`.

[Kani](https://model-checking.github.io/kani/) checks the Rust itself, in two
places: the decision functions in `backend/crates/ak-gates` (see
[Kani proofs](#kani-proofs)) and the Maven version sort (Maven 3.9's order),
under `kani/maven-order/`. The sort also has an experimental proof about a
model, for lists of any length, under [`rattle/`](rattle/README.md).

## Layout

```
formal/
  lakefile.toml               Lake package (no dependencies, no Mathlib)
  lean-toolchain              pinned Lean version
  ArtifactKeeper.lean         root: imports every model
  ArtifactKeeper/<Area>/<Rule>.lean
  tla/                        TLA+ models of concurrent protocols (TLC)
  kani/maven-order/           Kani proofs of the Rust that ships
  rattle/                     Experimental: proofs in Rattle's proof language
```

`<Area>` follows the backend's own grouping (`Scan`, `Auth`, `Storage`, ...).

## Models

| Model | Mirrors | Result |
|---|---|---|
| `AgeGate/CheckDecision.lean` | `decide_age_gate_check` (`backend/src/services/age_gate_service.rs`) | A version is served exactly when it is not rejected and either meets the threshold or carries a manual approval the current policy still honours. A rejection always blocks; below the threshold an automatic approval, or one bound to another identity, never serves. |
| `AgeGate/PolicyRelaxation.lean` | `AgeGatePolicy::is_relaxed_by` (`backend/src/services/age_gate_service.rs`) | Holds over time: any run of individually allowed changes to an enabled gate leaves it enabled, in the same mode, with a minimum age that never drops. |
| `Approval/ConsumeOnce.lean` | `classify_approval_consume`, `try_consume_approval`, `approve_promotion`, `reject_promotion` (`backend/src/api/handlers/approval.rs`) | The /promote claim is single use, bound to its (artifact, source, target) and refuses pending and rejected rows. As first written the review handlers checked `pending` and wrote without a guard, so a reject that answered could be followed by the promotion it rejected, a promoted row could end `rejected`, and two approves both copied (counterexamples kept). With the guarded claim, taken in the transaction that records the promotion and held until it commits, none of these happens over any interleaving (proved). Approvals have no expiry. |
| `Auth/CsrfContract.lean` | `violates_csrf_contract`, `is_state_changing_method`, `is_cors_simple_mutation`, `content_type_is_safelisted`, `credential_is_session_cookie`, `resolve_credential` / `extract_token`, `declares_same_origin`, `violates_basic_csrf_contract`, `credential_is_basic_authorization` (`backend/src/api/middleware/auth.rs`) | A request that `extract_token` authenticates with the session cookie and that carries no same-origin proof (`X-Requested-With`, or `Sec-Fetch-Site: same-origin`/`none`) is refused when it is any mutation and carries another `Sec-Fetch-Site` stamp, or, with no stamp, when a cross-origin page could send it without a CORS preflight (a `POST` with no or a safelisted `Content-Type`), whatever browser signals it carries. Without a stamp, preflighted mutations (`PUT`/`PATCH`/`DELETE`, a JSON or binary `POST`) pass, which is sound only while CORS lets no attacker origin send credentials (not so for private-network origins in development mode). Header-authenticated requests and reads always pass the cookie rule. The `Basic` credential a browser caches from its native prompt has its own rule (GHSA-755g-4f83-vxj7): a mutation it authenticates is refused when `Sec-Fetch-Site` is present and not `same-origin`/`none`, or absent or `none` with a foreign `Origin`, and a request with neither header (every native client) passes; `csrf_guard` refuses any cross-site or same-site stamped mutation riding either ambient credential without a proof. Keeps, now refused, the two inputs the earlier contract let through (GHSA-w5vm-m86f-xwmj), a `no-cors` multipart POST to a plain-HTTP origin and an unreadable `X-API-Key` beside the cookie, and the two dev-mode shapes a content-type-only rule let through (a same-site JSON token mint, a same-site `DELETE`). The `Content-Type` classes, the `Sec-Fetch-Site` proofs and the state-changing methods are each pinned row by row (`contentTypeSafelisted_eq_false_iff`, `declaresSameOrigin_iff`, `isStateChanging_iff`), and the oracle vectors replay every row and the whole contract through the Rust. Also: a failed token validation never proceeds on that token's identity. |
| `Auth/TicketScope.lean` | `ticket_method_allowed`, `ticket_path_allowed`, `try_resolve_ticket_auth` (`backend/src/api/middleware/auth.rs`) | A download ticket authenticates only `GET`/`HEAD`; one bound to a path authenticates only that exact raw path (no prefix, trailing-slash, case, double-slash, `..` or percent-encoded variant); a spent ticket or one with no recorded repository scope authenticates nothing. Records what the guarantee does not cover: a ticket minted without `resource_path` reaches any read path, and the binding ignores the query string. |
| `Auth/MintRepoCeiling.lean` | `AuthExtension::mint_repo_ceiling` (`backend/src/api/middleware/auth.rs`) and `AccessScope::grants` (`backend/src/models/access_scope.rs`) | Holds over time: through any chain of mints, a token reaches only repositories the original credential reached. Shows the empty-allowlist refusal is load-bearing: without it, "restricted to nothing" mints "unrestricted". |
| `Auth/ExposureClassification.lean` | `classify_access_scope`, `classify_exposure` and their use in `accessible_users_core` (`backend/src/api/handlers/admin_security.rs`) | The accessible-users report never enumerates a public or internal repository. Records that `classify_exposure` alone would call an internal repository `enumerable`, so the caller's guard is load-bearing. |
| `Auth/RepoMutationGates.lean` | `project_admin_allowed`/`require_project_admin`/`has_system_repo_admin`/`can_assign_to_project` (`projects.rs`), `require_unscoped_admin` (`middleware/auth.rs`), `ensure_sync_authorized` (`curation.rs`), `require_public_visibility_allowed` (`repositories.rs`), `build_mutation_allowed` (`builds.rs`); `sync_tenant_access_allowed`, `member_mutation_admin_allowed` and the rules behind the project, instance-wide and build gates are in `backend/crates/ak-gates/src/access.rs` | Project administration, curation sync and curated versions, and virtual-member mutations are confined to the token's repository scope, admin or not: a repository-restricted credential never administers a project or assigns repositories to one, curation reaches only repositories in scope, and the instance-wide admin gates (`require_unscoped_admin`) refuse it. Member mutations also need admin or `repository:admin`; builds change only by admin or creator; no repository turns public with guest access off; curation needs a grant on a non-public repository. |
| `Auth/RepoReadGates.lean` | `with_scope_gated_admin` (`middleware/auth.rs`), `classify_repo_access`/`intersect_token_scope` (`search.rs`), `tree_access_allowed`/`authorize_tree_read` (`tree.rs`), `require_visible` (`repositories.rs`) | A repository-restricted credential is never an effective admin. Search, the tree browser and `require_visible` confine a private repository to the token scope and an admin or grant, and the tree is never more permissive than `require_visible`. Records that search's action-blind role arm lists repositories the tree refuses. |
| `Auth/ReadBaseline.lean` | `read_baseline` (`backend/src/api/handlers/repositories.rs`, the decision `require_visible` takes) and `read_principal` (`backend/src/api/middleware/auth.rs`) | A credential whose scopes do not allow reading artifacts (neither `read:artifacts` nor `write:artifacts`, since publishing includes reading) gets exactly the anonymous answer on every visibility, whatever its owner's grants, admin flag or repository restriction; a credential that may read, a publish-only one, and the anonymous caller are answered as before. Keeps the pre-fix counterexample: a `trigger:sync` token read an `internal` repository (GHSA-cq62-w9h8-9q63). |
| `Curation/RuleEvaluation.lean` | `CurationService::evaluate_rules` (`backend/src/services/curation_service.rs`) | First-match evaluation shared by PyPI, npm, conda and every curated format: the first applicable rule decides, rules below a matching block cannot unblock, and no applicable rule gives the default. States the cost of skipping undecidable rules: a constraint that blocks every version still admits a request that names no version. |
| `Proxy/MemberWalk.lean` | `classify_cache_probe`, `classify_streaming_cache_probe`, `classify_local_fetch_failure`, `classify_streaming_local`, `classify_stream_upstream`, `classify_streaming_upstream`, `upstream_candidate_indices`, `resolve_members_two_phase` (`backend/src/api/handlers/proxy_helpers.rs`) | A member that stops the walk makes every member below it irrelevant; a Local policy block and a Remote's held cache entry always stop it, whatever the member's breaker and deadline; the streaming and buffered classifiers agree on every upstream error and every probe whose headers build. As first written a held cache entry went to Pass 2, where an open download breaker or a missed deadline answered `Unavailable` and the default walk served a lower member's copy (counterexample kept); with the hold terminal but the held member still behind its breaker, an outage answered 503 instead of the hold (counterexample kept). The held member is now asked without its breaker or deadline, so the hold answers (proved). |
| `Proxy/OriginGateMemo.lean` | `gate_through_memo` and its by-id and by-key callers (`backend/src/services/proxy_service.rs`), scoped in `maven_remote_stream` (`backend/src/api/handlers/maven.rs`) | Holds over the gate calls in one memo scope, with policies that may change part-way: a caller by id is allowed only by its own evaluation or an earlier one for the same Remote; nothing is allowed when no evaluation allows; the memo never evaluates more often; with steady policies callers by id get their own answers. For the Maven jar GET's scope, what is served is decided by the content fetch's own evaluation, and the sidecar read can differ only on an allowed jar. Records both differences: a deny written mid-scope, and the key re-pointed to another Remote, which change only the checksum header there. Liveness is not modelled. |
| `Quarantine/DownloadGate.lean` | `download_decision` and `admin_quarantine_allowed` (`backend/crates/ak-gates/src/quarantine.rs`), which `download_gate` and `check_download_allowed` (`backend/src/services/quarantine_service.rs`) turn into HTTP answers. Every theorem also has a Kani harness on the Rust itself: see [Kani proofs](#kani-proofs). | A rejection never downloads; a hold with no expiry never lapses; a timed hold blocks for exactly its window and, once lapsed, stays lapsed; quarantine-now always blocks and is refused on a rejection. An unrecognised status (`QuarantineStatus::Unknown`) is refused with a 409, whatever its expiry: an artifact downloads only when its status is NULL, carries no hold, or is a timed hold that has lapsed. |
| `Scan/ScanState.lean` | `classify_scan_state` and `ScanState::is_unscanned` (`backend/crates/ak-gates/src/scan.rs`), used through `backend/src/services/scan_state.rs` | The original fall-through passes a row with an unrecognised status (counterexample included). With the fall-through closed, the gate is passed exactly when a scan completed or every row is "not applicable". Covers only the ungated classifier; the gates call `classify_gated_scan_state`, which adds the refusals for what a completed scan could not grade (`Inconclusive`, `ArchiveUnread`) and is proved by Kani only (below). |

## Kani proofs

A Lean model is a copy of a rule. [Kani](https://model-checking.github.io/kani/)
is a model checker for Rust: a harness calls the real function with every
possible input and asserts the guarantee, so there is no copy to drift
(#6830). Most of the functions it checks live in `backend/crates/ak-gates`, a
crate with no dependencies, so a proof run compiles that crate and nothing
else. The Maven version sort is checked by a crate of its own,
`formal/kani/maven-order`, which includes the backend's source file (#7429).

```bash
cargo install --locked kani-verifier --version 0.68.0 && cargo kani setup   # once
cargo kani -p ak-gates                       # every harness, about two minutes
python3 scripts/ci/kani-mutants.py           # every deliberate break is caught
python3 scripts/ci/check-kani-harnesses.py check
(cd formal/kani/maven-order && cargo kani)   # the Maven version sort
```

CI runs the first three in `.github/workflows/kani.yml` when the crate or the
scripts change, and the last in `.github/workflows/formal.yml`. The Kani
version is pinned in both workflows; bump the two and the command above in
the same change.

### Which tool

| The guarantee is about | Use |
|---|---|
| One pure function over enums, numbers, options and short fixed-size data | Kani, on the function itself |
| A sequence of operations, a protocol, or an unbounded chain (a hold released and re-applied, a chain of token mints, an interleaving of two requests) | Lean (or the workflow specifications of #6834) |
| Async code, or anything that needs the database | Neither: an integration test, with a model of the rule if it is subtle |
| String-heavy matching (globs, version comparison, path normalisation) | Property and differential tests; Kani is slow on strings and proves them only up to a short length |

No new Lean model is added for a rule Kani can check directly. A model is
retired once each of its theorems has a named harness in the table below and
its oracle vectors, if it has any, have been replaced by a checked-in decision
table.

### Harness rules

`scripts/ci/check-kani-harnesses.py` enforces these for the harnesses under
`backend/crates`; it does not read `formal/kani/maven-order`:

- every harness has `#[kani::unwind(N)]`, so a loop nobody expected fails
  fast instead of running for minutes;
- every harness has at least one `kani::cover!`. Kani reports a cover no
  input reaches, which is how a proof that holds only because its assumptions
  contradict each other is noticed;
- every `kani::assume` has a comment saying why the restriction is sound.

And one the script cannot check: a harness is added together with a mutant in
`scripts/ci/kani-mutants.py` that it kills. A proof counts once it has been
seen to fail (#6821).

### Theorems and their harnesses

Harnesses are in the `proofs` module of the file named.

| Lean theorem | Kani harness | Notes |
|---|---|---|
| `Quarantine.DownloadGate.rejected_never_downloads` | `quarantine::proofs::rejected_never_downloads` | |
| `Quarantine.DownloadGate.permanent_hold_never_lapses` | `quarantine::proofs::permanent_hold_never_lapses` | |
| `Quarantine.DownloadGate.timed_hold_blocks_until_expiry` | `quarantine::proofs::timed_hold_blocks_until_expiry` | |
| `Quarantine.DownloadGate.lapsed_hold_stays_lapsed` | `quarantine::proofs::lapsed_hold_stays_lapsed` | |
| `Quarantine.DownloadGate.unrecognised_status_blocks` | `quarantine::proofs::unrecognised_status_blocks` | |
| `Quarantine.DownloadGate.downloads_only_when_cleared_or_lapsed` | `quarantine::proofs::downloads_exactly_when_cleared_or_lapsed` | Stronger: both directions, and over the seven real statuses and NULL where the model has four classes. |
| `Quarantine.DownloadGate.admin_quarantine_refused_on_rejection` | `quarantine::proofs::admin_quarantine_refused_exactly_on_rejection` | Stronger: refused on a rejection and on nothing else. |
| `Quarantine.DownloadGate.admin_quarantine_always_blocks` | `quarantine::proofs::admin_quarantine_always_blocks` | The row quarantine-now writes (`quarantined`, no expiry) is modelled in the harness, as it is in the Lean; the SQL that writes it is not checked by either. |
| (none: the model starts from a decoded status) | `quarantine::proofs::parse_is_exact`, `quarantine::proofs::known_statuses_round_trip` | Decoding the column is exact and fails closed. `parse_is_exact` is bounded: every string of up to 12 bytes. |

### Guarantees stated in the harnesses

The guarantees of the other functions in `ak-gates` (#6863). Some of these
rules also have a Lean model, which stays: `AgeGate/CheckDecision`,
`AgeGate/PolicyRelaxation`, `Auth/MintRepoCeiling`, `Auth/ReadBaseline`,
`Auth/RepoMutationGates`, `Auth/RepoReadGates` and `Scan/ScanState`. Their
theorems are not yet matched to harnesses one by one. For the other rules the
harness is the only proof.

| Function (`backend/crates/ak-gates/src/`) | Guarantee | Harnesses |
|---|---|---|
| `quarantine::status_after_scan` with `download_decision` | For an artifact under a timed hold: the status findings leave never downloads, whatever the clock or a stale expiry says; the one a clean scan leaves always does. Without a timed hold findings leave `flagged`, which downloads. | `quarantine::proofs::scan_verdict_decides_the_download` |
| `quarantine::classify_hold_source` | A hold answers as a scan-policy refusal only when a scan policy recorded it, and as a plain quarantine only for an `admin` source or a timed upload hold; no source, or an `upload` label on a hold with no expiry, asks the policy (#4510). | `quarantine::proofs::a_hold_is_answered_by_its_source` |
| `quarantine::hold_window_millis` | No configured hold duration overflows: the window is within five thousand years for every `i64`, exact inside that range, and a longer duration never gives a shorter window. | `quarantine::proofs::no_configured_duration_overflows`, `a_longer_duration_is_never_a_shorter_window` |
| `scan::classify_scan_state` | The precedence table, both directions. An artifact counts as scanned only on a completed row or on rows that all say the scanner does not apply; no rows, a crash, a scan in flight or a row status this build does not recognise never do. | `scan::proofs::classification_follows_the_precedence_table`, `scanned_only_on_evidence`, `unrecognised_row_status_is_not_vetting`, `does_not_apply_never_hides_a_crash_or_a_running_scan` |
| `scan::classify_gated_scan_state` | The classifier every `block_unscanned` gate calls, both directions: a scanner's last completed scan refused for an ungraded operating-system package is `Inconclusive`, else one refused for an unread archive is `ArchiveUnread`, else `classify_scan_state`. A refused row leaves the artifact unscanned whatever the other rows hold; a reason that is not refused changes nothing. | `scan::proofs::gated_classification_follows_its_table`, `a_refused_scan_is_never_vetted`, `without_a_refusal_the_gated_state_is_the_plain_one` |
| `scan::any_scanner_left_os_package_ungraded`, `scan::any_scanner_left_archive_unread` | Exactly: some scanner's last completed scan carries one of those reasons, refused or not; every refused row is one of them. | `scan::proofs::left_ungraded_is_exact` |
| `scan::any_scanner_failed` | Exactly: some scanner's latest row is a crash, or a row reopened for a retry after one (#5942). Nothing else in the set masks it (#3142). | `scan::proofs::scanner_failure_is_exact`, `a_crash_is_never_masked`, `a_row_is_never_both_inapplicable_and_failed` |
| `scan::block_unscanned_violated`, `scan::cve_rule_blocks_on_scan_state` | Fire on exactly `InProgress`, `Failed`, `NeverScanned`, `Inconclusive` and `ArchiveUnread` (#1649); from rows, through `classify_gated_scan_state`, the gate passes exactly when no last completed scan is refused and a scan completed or every row is "not applicable". | `scan::proofs::block_unscanned_fires_exactly_on_unscanned`, `block_unscanned_passes_only_vetted_artifacts` |
| `scan::block_uncataloged_violated`, `scan::post_scan_gates` | The severity check runs whenever there is something to grade, and a failed scanner never switches it off. | `scan::proofs::block_uncataloged_is_a_conjunction`, `severity_is_graded_whenever_there_is_something_to_grade` |
| `age_gate::decide_age_gate_check` | A rejection always blocks. A version below the threshold is served only on a manual approval recorded under the current policy identity (or a pre-identity one); an automatic approval or one from another identity is voided. Ageing never blocks a version that was being served. | `age_gate::proofs::a_rejection_always_blocks`, `too_new_is_served_only_on_a_standing_manual_approval`, `an_automatic_approval_is_never_sticky`, `an_approval_under_another_identity_does_not_carry_over`, `writes_follow_from_the_row`, `ageing_never_blocks_a_served_version` |
| `age_gate::may_relax_review`, `age_gate::policy_is_relaxed` | Only an instance administrator approves or reopens a review an instance administrator decided (#4238). Disabling the gate, lowering the age and switching the mode are relaxations; an unchanged policy and a higher age are not. | `age_gate::proofs::only_an_instance_admin_relaxes_a_locked_review`, `policy_relaxation_is_exact` |
| `access::effective_admin`, `access::list_visibility` | A credential acts as an administrator only when its owner is an admin, its scope ceiling grants `admin` and it is not restricted to some repositories (GHSA-vvc3, GHSA-8jr5-m466-gr96). Only such a credential lists every repository; a restricted one gets its token set whoever owns it (#3901), which the caller must still narrow to what the owner may list; one that reads nothing lists what an anonymous caller lists (GHSA-cq62-w9h8-9q63). | `access::proofs::a_restricted_credential_is_never_an_effective_admin`, `only_an_effective_admin_lists_everything` |
| `scope::scope_grants`, `scope::intersect_scope`, `scope::mint_ceiling` | A restriction grants exactly its members and an empty one nothing. Narrowing a visible set by a token's restriction grants an id exactly when both do, and a restricted token never yields "no restriction" (#1803). A restricted credential mints a token with its own restriction or is refused, never an unrestricted one (GHSA-qh2h-m7hp-27pc). The list proofs are for restrictions of up to two ids. | `scope::proofs::an_empty_restriction_grants_nothing`, `a_token_never_widens_what_is_visible`, `a_restricted_credential_never_mints_unrestricted` |
| `policy::resolve_guest_access`, `policy::guest_fallback_after_read_failure` | An environment pin always wins; without one a stored value that is not a boolean refuses guests. A failed read admits guests only through a pin or the last answer, never from nothing. | `policy::proofs::a_malformed_setting_never_admits_guests`, `a_failed_read_never_admits_guests_on_its_own` |
| `policy::validate_expiry_rule`, `policy::expiry_decision`, `policy::cap_expiry`, `policy::cap_optional_expiry` | A policy is valid exactly when `1 <= min <= max <= 3650` with its default in range. Under a valid policy that binds a request, the policy step yields only an expiry inside the range and never none (#3460); the presenting credential's expiry may then shorten the result, never lengthen it. The cap functions return an expiry no later than the one they are given nor the credential's, and `cap_optional_expiry` returns none only when both are absent (GHSA-756c-4f93-5cmr). | `policy::proofs::a_valid_policy_is_within_the_ceiling`, `an_enforced_policy_never_mints_outside_its_range`, `an_exchanged_token_never_outlives_its_credential`, `an_optional_expiry_is_capped_at_the_presenter` |
| `access::read_baseline`, `access::tree_access_allowed` | The read rule exactly: `public OR (reads AND in_scope AND (internal OR is_admin OR grants))`. Token scope binds ahead of admin: outside its repository restriction a credential gets a non-public repository hidden, administrator included (GHSA-8jr5-m466-gr96). An internal repository is never anonymous. The tree browser and the repository read gate give the same answer on every input. | `access::proofs::the_read_rule_is_exact`, `a_restricted_token_reads_nothing_out_of_scope`, `internal_is_never_anonymous`, `a_credential_is_never_worse_than_none`, `tree_read_agrees_with_the_repository_read` |
| `access::sync_tenant_access_allowed`, `project_admin_allowed`, `unscoped_admin_allowed`, `build_mutation_allowed`, `member_mutation_admin_allowed`, `should_allow_repo_access` | A credential restricted away from the target is refused by the sync, project and instance-wide gates whatever else it holds; each gate's rule exactly. | `access::proofs::a_restricted_token_administers_nothing_out_of_scope`, `the_mutation_gates_are_exact`, `the_coarse_gate_refuses_only_anonymous_on_non_public` |
| `net::classify_ipv4` | Over all 2^32 addresses: loopback, link-local, `0.0.0.0`, broadcast and the metadata addresses are refused whatever the allowlist says; RFC 1918 and carrier-grade NAT are refused unless allowed; everything else is open. | `net::proofs::ipv4_classes_are_the_documented_ranges`, `the_allowlist_never_opens_a_refused_address` |
| `net::classify_ipv6` | An IPv4 address written inside an IPv6 one (IPv4-mapped, NAT64 `64:ff9b::/96`, IPv4-compatible) gets the IPv4 answer, for every IPv4 address. Loopback, unspecified, `fe80::/10` and the metadata address are refused; `fc00::/7` and `64:ff9b:1::/48` need the allowlist; an address in none of the named ranges is open. | `net::proofs::ipv4_inside_ipv6_gets_the_ipv4_answer`, `ipv6_own_ranges`, `ipv6_outside_the_named_ranges_is_open` |
| `net::ipv4_in_prefix`, `net::ipv6_in_prefix` | CIDR membership is "the top `prefix` bits agree", for every network, address and prefix byte, with no panic; a shorter prefix contains a longer one. | `net::proofs::ipv4_prefix_membership_is_exact`, `ipv6_prefix_membership_is_exact`, `a_shorter_prefix_contains_a_longer_one` |
| `bounds::security_score` | Always in `0..=100`, with no overflow for any four `i32` counts; any critical finding caps it at 75 and four make it 0; a score of 90 or more means no critical and at most one high; another finding never raises it. | `bounds::proofs::the_score_stays_in_range`, `findings_always_cost`, `another_finding_never_raises_the_score` |
| `bounds::grade_band` | A higher score never grades lower; A is exactly 90 and above, F exactly below 25. With the score: a critical finding is never better than B, an A means no critical and at most one high finding, four criticals are an F. | `bounds::proofs::a_higher_score_never_grades_lower`, `a_critical_finding_never_grades_a` |
| `bounds::inclusive_range`, `bounds::exclusive_end`, `bounds::chunk_last_byte` | A ranged read is refused when empty or past `u64`; otherwise it starts at the offset and covers exactly its length. An upload chunk never ends before it starts. | `bounds::proofs::a_read_range_covers_exactly_its_length`, `a_chunk_never_ends_before_it_starts` |
| `bounds::adaptive_part_size`, `bounds::target_parts`, `bounds::parts_per_tier` | A multipart part size stays inside its bounds for every object size, part index and part budget, with no division by zero; a streamed part never shrinks as the index climbs and is at its maximum from the tenth tier on. The part count aimed for never passes the budget, and an object of known size (checked below 2^20 bytes and 1,024 parts) fits it unless its part size is at the maximum. | `bounds::proofs::a_part_size_stays_within_its_bounds`, `a_known_size_fits_the_part_budget` |
| `bounds::page_offset`, `bounds::page_offset_within`, `bounds::offset_for`, `bounds::page_offset_i64` | The page is at least 1, the page size within its floor and its cap, and the offset never negative, for every query value. The offset is exactly `(page - 1) * per_page` for any cap below 2^31 and saturates above that. | `bounds::proofs::the_offset_is_never_negative`, `the_bounded_offset_is_exact`, `the_offset_of_a_page_is_exact`, `the_signed_offset_is_never_negative` |
| `bounds::upload_session_body_limit` | What a session holds plus what it may still take never passes the cap; a negative stored size admits nothing. | `bounds::proofs::a_session_never_passes_its_cap` |
| `bounds::part_range` | Each part of a multipart copy stays inside the object, is at most the part size and at least one byte, for every `u64` input; for objects of up to six bytes the parts tile the object exactly. | `bounds::proofs::a_part_stays_inside_the_object`, `the_parts_tile_the_object` |
| `bounds::checked_header_len` | A header length declared inside an uploaded file is accepted only when it is non-zero, within the limit, and fits the file after its 8-byte prefix; both directions. | `bounds::proofs::an_accepted_header_fits_the_file`, `a_refused_header_names_its_reason` |

`access::read_baseline` also keeps its Lean model
(`Auth/ReadBaseline.lean`) and the oracle vectors the backend replays; the
harnesses add the cross-check against the tree browser, which the model does
not have. `a_credential_is_never_worse_than_none` is stated for visibility
only: a principal that may read is asked for a grant and is not offered an
anonymous read rule (#1849), and the harness has a cover showing that case.

The slice proofs (`classify_scan_state`, `classify_gated_scan_state`,
`any_scanner_failed`, the two `any_scanner_left_*`) are bounded at four rows
in each slice. All of them fold per-row facts with no counting, so four rows
reach every combination the rules distinguish; that argument is made by hand,
not by Kani.

The backend reduces each database row to the typed facts these functions
read: `ScanStateRow::facts` (`backend/src/services/scan_state.rs`) decodes the
status and the completeness reason and matches the two error-text markers, and
`decide_age_gate_check` (`backend/src/services/age_gate_service.rs`) decodes
the review status. Those reductions are plain string matches covered by unit
tests, not by Kani.

The address proofs are about classification. Which addresses the operator
has allowed (`private_ip_allowed_by`, the CIDR list parser) and the hostname
blocklist are string and environment handling in
`backend/src/api/validation.rs`, covered by its tests; and that the address
checked is the address connected to is a property of the HTTP client's DNS
pinning, not of these functions.

What the harnesses assume and do not prove: timestamps are `i64` in the
proofs and `chrono::DateTime<Utc>` in the backend, and the gate uses only
their order, so that `chrono` orders instants correctly is taken on trust;
and `download_gate`'s mapping of each decision to its HTTP error is a
four-arm match with no catch-all, covered by the unit tests and the oracle
vectors, not by Kani.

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
| `Auth/ReadBaseline.lean` | `vectors/read_baseline.txt` | `read_baseline_matches_the_lean_vectors` in `backend/src/api/handlers/read_scope_ceiling_tests.rs` |
| `Quarantine/DownloadGate.lean` | `vectors/quarantine_download_gate.txt` | `matches_the_vectors_generated_from_the_lean_model` in `backend/src/services/quarantine_service.rs` |
| `Auth/CsrfContract.lean` | `vectors/csrf_contract.txt` | `csrf_matches_the_vectors_generated_from_the_lean_model` in `backend/src/api/middleware/auth.rs` |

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
