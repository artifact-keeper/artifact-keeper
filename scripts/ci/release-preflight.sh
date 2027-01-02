#!/usr/bin/env bash
#
# Pre-tag release readiness check (issue #3042).
#
# Run this BEFORE cutting a release/RC tag (see RELEASING.md). It asserts that
# THE REF BEING CUT is actually releasable, so a stale tree does not cost a
# full re-cut cycle. The motivating incident (#3039): v1.7.0-rc.1 stalled ~90 minutes at
# docker-publish's Security Scan because `main` was missing two trivy-CLI CVE
# suppressions that lived only on `release/1.6.x` (#2997/#3040). Security Scan
# HARD-gates the multi-arch manifest, which gates resolve-candidate-digest,
# which gates the ENTIRE release-gate chain -- so a missing suppression turns
# into a silent 90-minute stall with a draft release at the end. The signal was
# already visible (`Docker Publish [push/main]` had been red for 5 commits);
# nothing checked it before tagging. This gate is that check.
#
# What it verifies:
#   1. TRIVYIGNORE DRIFT (hard): every suppression on every active `release/*`
#      branch must be ACCOUNTED FOR on main -- either as a live suppression
#      token, or as an explicit `# RETIRED: <token>` tombstone line. A CVE
#      suppressed on a hotfix branch and neither carried nor tombstoned on
#      main means main's images fail Security Scan -> no release can be cut
#      from main. This is the exact #3039 gap. Enumeration mirrors
#      check-migration-ledger.sh.
#
#      This one check is MAIN-CENTRIC and is skipped (loudly) when the audited
#      ref is a `release/*` branch. Its subject is "can a cut from main clear
#      Security Scan given what the maintenance branches suppress"; a
#      maintenance branch's own images are scanned against its OWN
#      .trivyignore, so another branch's suppressions say nothing about it and
#      the branch comparing against itself is vacuous. Running it anyway would
#      manufacture drift findings that no cut from that branch can act on.
#
#      The tombstone form exists because a plain superset rule makes the set
#      monotonic (#3309): a suppression provably dead for main's images could
#      never be DELETED while any release branch still listed it, so the file
#      drifted from "the residual set" toward "everything ever worked
#      around". A `# RETIRED: <token>` line is the machine-read record that
#      main removed the token DELIBERATELY (the finding is absent from main's
#      images), as opposed to never having received it (the #3039 forward-port
#      miss, which still hard-fails). Retiring is a reviewable diff, and a
#      token listed BOTH live and retired is a contradiction and fails.
#   2. VERSION-SET CONSISTENCY (hard): the workspace version in Cargo.toml,
#      the OpenAPI info version in backend/src/api/openapi.rs, and the
#      artifact-keeper-backend entry in Cargo.lock must all agree. A partial
#      bump ships a stale version string (see RELEASING.md step 2).
#   3. DOCKER-PUBLISH HEALTH FOR THIS COMMIT (hard, when it can be measured):
#      whether the `Docker Publish` run for the EXACT commit being tagged
#      (HEAD) published its multi-arch manifest (i.e. Security Scan passed).
#      A red/skipped manifest here does not merely "predict" the same stall
#      on the tag -- it is the same job, on the same images, with the same
#      gate. If it is red, the cut stalls.
#
#      Selection is by `head_sha`, NOT by recency (#3338). "Latest run on
#      main" is a proxy that diverges from the question that matters whenever
#      main has moved since the last publish, a publish is still in flight,
#      or the list API answers stalely -- the v1.7.2 cut lost time to a
#      blocking false red when the "latest run" query returned a ten-day-old
#      run while the actual latest (and green) run existed. A tag is cut on a
#      commit; the commit's own run is the measurement.
#
#      This check used to `warn` and let the script exit 0, so the tool printed
#      "a tag cut will likely stall" and "READY: ... Safe to cut the tag." in
#      the same breath (#3308). That is worse than having no preflight, because
#      it launders a measured red into an explicit go-ahead -- exactly the
#      "gate failure is cosmetic, promote anyway" reasoning the release freeze
#      was written to remove after the v1.5.8 integrity failure.
#
#      Note the asymmetry this fixes. Check 1 (trivyignore drift) is a PROXY
#      for "will Security Scan pass" and catches exactly one cause: a
#      suppression stranded on release/*. Check 3 is the DIRECT measurement.
#      Having the proxy hard and the measurement soft was backwards, and the
#      gap was reachable: on 2026-08-13 a newly-published advisory (#3307)
#      failed Security Scan on main while every hard check passed clean,
#      because the CVE affected main and the release branches equally so there
#      was no drift to find.
#
#      Outcomes, deliberately kept distinct -- "I did not look", "I could not
#      look", "there is nothing to look at yet" and "I looked and it is red"
#      are different claims:
#        * not measured (skipped, or `gh` absent)      -> note, not blocking
#        * could not measure (the gh query failed)     -> INFRA, exit 2
#        * no run for this commit (not built yet)      -> blocking, exit 1
#          NOT a pass and NOT "ran and failed": the images for this commit do
#          not exist, so a tag cut has nothing to resolve a digest from.
#        * run still queued/in progress                -> blocking, exit 1
#          (wait for it to finish and re-run; treating in-flight as absent
#          or as green would launder an unfinished measurement)
#        * measured red                                -> blocking, exit 1
#      PREFLIGHT_ALLOW_RED_PUBLISH only overrides the MEASURED-RED outcome:
#      "I looked, it is red, proceeding anyway" is a coherent human call.
#      There is no override for not-built/in-flight, because there is no
#      result to accept the risk of -- the digest resolution would simply
#      fail.
#
#   4. VERSION-PINNED IMAGE COLLISION (hard, when it can be measured): for each
#      component whose image tag comes from a checked-in VERSION file, whether
#      that exact tag is ALREADY published from different sources. Exact
#      version tags are never republished (#2457 / the v1.5.8 integrity
#      failure), so a changed component with an unbumped VERSION cannot
#      publish -- and the failure skips every remaining manifest, so
#      resolve-candidate-digest has nothing to pin and the whole release chain
#      stops.
#
#      The motivating incident: v1.7.2 was tagged on a commit where #3315
#      re-pinned the trivy base image inside docker/Dockerfile.scanner-adapter
#      but left docker/scanner-adapter/VERSION at 1.2.2. The tag's Docker
#      Publish failed with "1.2.2 already exists ... but scanner-adapter
#      sources changed", the chain stopped, and because the tag was immutable
#      it had to be deleted by hand.
#
#      Why nothing caught it earlier is the whole point of putting the check
#      HERE. The publish job derives `stable_requested` from the ref, and only
#      a clean `refs/tags/v*` (no hyphen) sets it. On main the job publishes
#      dev/sha tags and returns before the collision check; on a `-rc.N` tag it
#      does the same. So Docker Publish passed on main for the SAME commit, and
#      an RC would have passed too. The defect was reachable by exactly one
#      kind of run -- the real tag -- which is the most expensive place to
#      discover it and the one place it cannot be amended.
#
#      Same three-way outcome as check 3, for the same reason: a registry we
#      cannot read is not a registry that said yes.
#        * tag absent                                  -> ok, it will be created
#        * published, sources identical                -> ok (a rebuild may
#          still move the floating tags; the exact tag stays put)
#        * published, sources differ                   -> blocking, exit 1
#        * published, no provenance annotation         -> blocking, exit 1
#          (measured: the publish job hard-fails on this too)
#        * registry unreadable / commit unfetchable    -> INFRA, exit 2
#
#   5. CHANGELOG <-> COMMIT RECONCILIATION (hard, when it can be measured):
#      whether the pending entries -- the `## [Unreleased]` section plus the
#      unassembled fragments under changes/unreleased/ -- and the commit range
#      `<previous stable tag>..HEAD` describe the same set of work, in BOTH
#      directions. Checks 1-4 ask whether the release will build; this one
#      asks whether it will be described correctly -- which is the failure
#      mode that actually shipped, four times in eight releases (#3537). Full
#      rationale at the check itself.
#   6. CURATED NOTES ARE FINISHED (hard): `.github/release-notes/<version>.md`
#      for the version Cargo.toml names, when it exists, carries no `TODO` or
#      `DRAFT` marker. The 1.11.0 notes were drafted on main ahead of the cut
#      with TODOs in HTML comments (#4468); a comment does not render, so an
#      unfinished draft would publish silently as the Release body.
#   7. END-TO-END PROOF FOR EVERY CLOSED BUG (advisory until the 1.12.0
#      backfill lands; hard with PREFLIGHT_E2E_PROOF_MODE=enforce): every
#      closed type:bug issue in the milestone has a tier wired into the
#      release gate that COVERS it, a suite, or an exemption
#      (scripts/ci/check-e2e-proof.py milestone). Rationale at the check.
#   8. NIGHTLY FULL GATE RESULT (advisory, never blocks): the
#      `release-gate/nightly` status nightly-release-gate.yml wrote on this
#      commit, or on the commit it differs from only in release bookkeeping
#      (#6075). Red or missing warns and names the newest nightly-green
#      commit to cut from instead.
#
# Exit-code contract (mirrors scripts/ci/check-migration-ledger.sh):
#   0  ready       -- no blocking problem found.
#   1  NOT READY   -- a real, blocking problem (drift, version mismatch, or a
#                     measured-red Docker Publish for the audited commit).
#                     Fix it on the ref being cut before tagging; NEVER retry
#                     it away.
#   2  INFRA       -- tooling/network failure (git ls-remote / gh / file reads
#                     failed); retryable, NOT a readiness verdict.
#
# Exit 1 OUTRANKS exit 2 (#3538). If a check has already counted a blocking
# problem and a LATER check cannot be measured, the run exits 1, not 2: the
# blocking problem is definite, retrying will not remove it, and "retryable"
# is the wrong instruction to hand an operator who is already not ready. This
# does not weaken exit 2 in the direction that matters -- an indeterminate
# result still never reads as a pass, and nothing that used to block stops
# blocking. It only converts some exit-2s into exit-1s.
#
# Env overrides:
#   PREFLIGHT_REF    the ref this run is a statement about. Names the verdict
#                    line and decides whether check 1 applies. Defaults to the
#                    checked-out branch name; a detached HEAD reports as
#                    `HEAD`, which is not a `release/*` ref, so check 1 keeps
#                    its historical behaviour when nothing says otherwise.
#   PREFLIGHT_REPO   owner/name for the `gh api` calls (default: derived from
#                    the origin remote, else artifact-keeper/artifact-keeper).
#   PREFLIGHT_SKIP_DOCKER_HEALTH=1  do not run check 3 at all.
#   PREFLIGHT_ALLOW_RED_PUBLISH=1   run check 3, report a red result, but do
#                    not block on it. Deliberately SEPARATE from
#                    PREFLIGHT_SKIP_DOCKER_HEALTH: "do not look" and "I looked,
#                    it is red, proceeding anyway" are different decisions and
#                    should read differently in the transcript. Using this is a
#                    judgement call a human makes and owns; it is never a
#                    default, and it is not a way to make a red main green.
#   PREFLIGHT_SKIP_VERSION_PIN=1    do not run check 4 at all.
#   PREFLIGHT_SKIP_CHANGELOG_RECON=1  do not run check 5 at all.
#   PREFLIGHT_PREV_TAG              override the previous-stable-tag end of
#                    check 5's commit range (default: `git describe`). Exists
#                    for the self-test and for replaying a historical cut.
#   VERSION_PINNED_COMPONENTS_FILE  path to check 4's component table
#                    (default scripts/ci/version-pinned-components.txt).
#   PREFLIGHT_TAG_STATE_CMD         path to the tag-presence probe
#                    (default .github/scripts/registry-tag-state.sh).
#   PREFLIGHT_TAG_REVISION_CMD      path to the tag-revision probe
#                    (default .github/scripts/registry-tag-revision.sh).
#                    Both exist so the self-test can replay canned registry
#                    answers without a network or a docker daemon.
#
set -euo pipefail

# --- locate repo root -------------------------------------------------------
if ! ROOT="$(git rev-parse --show-toplevel 2>/dev/null)"; then
  echo "INFRA: not inside a git work tree" >&2
  exit 2
fi
cd "$ROOT"

# Check 5's exemption set, shared verbatim with the release-branch gate
# (scripts/ci/check-release-branch-commits.sh path C) so the two gates cannot
# exempt different things again (#3829).
_preflight_here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -r "${_preflight_here}/release-commit-exemptions.sh" ]]; then
  echo "INFRA: ${_preflight_here}/release-commit-exemptions.sh is missing; check 5 cannot decide which commits are exempt" >&2
  exit 2
fi
# shellcheck source=scripts/ci/release-commit-exemptions.sh
. "${_preflight_here}/release-commit-exemptions.sh"

RED=$'\033[31m'; GRN=$'\033[32m'; YEL=$'\033[33m'; RST=$'\033[0m'
[[ -t 1 ]] || { RED=""; GRN=""; YEL=""; RST=""; }
problems=0

note() { printf '  %s\n' "$*"; }
ok()   { printf '%s[ok]%s   %s\n' "$GRN" "$RST" "$*"; }
bad()  { printf '%s[FAIL]%s %s\n' "$RED" "$RST" "$*"; problems=$((problems + 1)); }
warn() { printf '%s[warn]%s %s\n' "$YEL" "$RST" "$*"; }

# The single exit point for "this check could not be measured" (#3538).
#
# An indeterminate result must never read as a pass -- that part is #3308's
# lesson and it is unchanged. It must not mask a verdict that is ALREADY
# definite either, and that part was reachable: every INFRA site below exits
# immediately, discarding whatever `problems` the earlier checks had already
# counted. A run where check 1 found real forward-port drift AND ghcr was
# briefly unreadable reported exit 2 -- "retryable" -- when the true answer
# was "you are not ready, and retrying will not help". Telling an operator to
# retry a definite red is how a red gets laundered into a rerun.
#
# So the exit code is the STRONGEST claim the run has actually earned:
#   * nothing blocking counted yet -> exit 2, INFRA, exactly as before.
#   * something blocking counted   -> exit 1, NOT READY.
# Checks only ever ADD problems (`bad` increments, nothing decrements), so a
# NOT READY reached here cannot be withdrawn by a check that did not run. The
# audit IS incomplete, though, so the verdict line says so instead of implying
# a clean sweep.
infra_exit() {
  if [[ "$problems" -gt 0 ]]; then
    echo "${RED}NOT READY${RST} to cut from ${AUDIT_REF:-?}@${AUDIT_SHA:-?}: $problems blocking problem(s) found before a later check could not be measured (see the INFRA line above)."
    echo "  The blocking problems are real and are not retryable. The remaining"
    echo "  checks did not run, so this audit is incomplete -- fix these, then"
    echo "  re-run the preflight for a full verdict."
    exit 1
  fi
  exit 2
}

# repo slug for gh
REPO="${PREFLIGHT_REPO:-}"
if [[ -z "$REPO" ]]; then
  origin="$(git config --get remote.origin.url 2>/dev/null || true)"
  REPO="$(printf '%s' "$origin" | sed -E 's#(git@[^:]+:|https?://[^/]+/)##; s#\.git$##')"
  [[ -z "$REPO" ]] && REPO="artifact-keeper/artifact-keeper"
fi

# extract sorted, unique CVE-/GHSA- tokens from stdin. `|| true` because a
# file with zero tokens is an answer, not an error (grep exits 1 on no match,
# which would abort the script under `set -euo pipefail`).
suppression_tokens() {
  { grep -oE '^(CVE-[0-9]{4}-[0-9]+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})' || true; } | sort -u
}

# extract sorted, unique tombstoned tokens (`# RETIRED: <token>` lines, #3309)
# from stdin. Anything after the token (a date, an issue ref) is free text.
retired_tokens() {
  { grep -oE '^# RETIRED: (CVE-[0-9]{4}-[0-9]+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})' || true; } \
    | sed 's/^# RETIRED: //' | sort -u
}

# --- which ref is this run a statement about? -------------------------------
#
# The workflow used to hardcode `ref: main` in its checkout, so a preflight
# dispatched from release/1.7.x audited main and said READY about it. Naming
# the ref in the verdict is what makes that mistake unrepeatable: a transcript
# that says which ref it evaluated cannot be read as one about another.
#
# refs/heads/ is stripped so `refs/heads/release/1.7.x` and `release/1.7.x`
# print (and match) identically no matter which of the two the caller passes.
AUDIT_REF="${PREFLIGHT_REF:-}"
if [[ -z "$AUDIT_REF" ]]; then
  AUDIT_REF="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo '?')"
fi
AUDIT_REF="${AUDIT_REF#refs/heads/}"
AUDIT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo '?')"

# True for a maintenance branch, false for main / a tag / a detached HEAD.
is_release_branch_ref() { [[ "$AUDIT_REF" == release/* ]]; }

echo "== release preflight =="
echo "repo: $REPO   ref: ${AUDIT_REF}@${AUDIT_SHA}"
echo

# --- check 1: .trivyignore forward-port drift -------------------------------
echo "1) .trivyignore forward-port drift (main must account for release/* suppressions)"
if is_release_branch_ref; then
  note "NOT APPLICABLE: this check asks whether MAIN accounts for the"
  note "suppressions on every release/* branch, and the audited ref is"
  note "${AUDIT_REF}. A maintenance branch's images are scanned against its own"
  note ".trivyignore, so another branch's suppressions are not a claim about"
  note "this cut -- and comparing the branch against itself is vacuous."
  note "Run this check against main (its forward-port drift is main's problem)."
elif [[ ! -f .trivyignore ]]; then
  warn "no .trivyignore at repo root -- skipping drift check"
else
  main_tokens="$(suppression_tokens < .trivyignore)"
  main_retired="$(retired_tokens < .trivyignore)"
  # A token both live and tombstoned is a contradiction: the file claims
  # "this is an active exception" and "this was deliberately removed" at
  # once. Fail rather than pick a winner (#3309).
  contradiction="$(comm -12 <(printf '%s\n' "$main_tokens") <(printf '%s\n' "$main_retired") | grep -v '^$' || true)"
  if [[ -n "$contradiction" ]]; then
    bad ".trivyignore lists token(s) BOTH as live suppressions and as '# RETIRED:' tombstones:"
    while IFS= read -r c; do [[ -n "$c" ]] && note "  - $c"; done <<< "$contradiction"
    note "  -> delete one of the two lines per token; a token is live or retired, never both."
  fi
  # What main accounts for: live suppressions plus deliberate retirements.
  covered="$(printf '%s\n%s\n' "$main_tokens" "$main_retired" | grep -v '^$' | sort -u)"
  # enumerate active release branches (works on a shallow checkout)
  if ! remote_refs="$(git ls-remote --heads origin 'release/*' 2>/dev/null)"; then
    echo "INFRA: git ls-remote for release/* failed" >&2
    infra_exit
  fi
  rel_branches="$(printf '%s\n' "$remote_refs" | sed -E 's#^[0-9a-f]+\trefs/heads/##' | sort -u)"
  if [[ -z "$rel_branches" ]]; then
    note "no active release/* branches -- nothing to compare"
    ok "trivyignore drift: n/a"
  else
    drift=0
    while IFS= read -r br; do
      [[ -z "$br" ]] && continue
      # read that branch's .trivyignore without a full fetch
      if ! rel_content="$(gh api "repos/$REPO/contents/.trivyignore?ref=$br" --jq '.content' 2>/dev/null | base64 -d 2>/dev/null)"; then
        warn "could not read .trivyignore from $br (no file or gh error) -- skipping"
        continue
      fi
      rel_tokens="$(printf '%s\n' "$rel_content" | suppression_tokens)"
      # tokens present on the release branch but neither live nor tombstoned
      # on main: the #3039 forward-port miss, still a hard failure.
      missing="$(comm -23 <(printf '%s\n' "$rel_tokens") <(printf '%s\n' "$covered") | grep -v '^$' || true)"
      # tokens the release branch still suppresses that main has RETIRED:
      # accounted for, but say so -- a retirement is a claim about main's
      # images, and it should be visible in the transcript, not silent.
      retired_hits="$(comm -12 <(printf '%s\n' "$rel_tokens") <(printf '%s\n' "$main_retired") | grep -v '^$' || true)"
      if [[ -n "$missing" ]]; then
        bad "main is MISSING suppressions that $br has:"
        while IFS= read -r m; do [[ -n "$m" ]] && note "  - $m"; done <<< "$missing"
        note "  -> forward-port these to main's .trivyignore before tagging (see #3039),"
        note "     or -- ONLY if the finding is measured absent from main's images --"
        note "     record the removal as a '# RETIRED: <token>' tombstone (see #3309)."
        drift=$((drift + 1))
      elif [[ -n "$retired_hits" ]]; then
        note "$br: main covers all of its suppressions ($(printf '%s' "$retired_hits" | grep -c . ) via RETIRED tombstones)"
      else
        note "$br: main covers all of its suppressions"
      fi
    done <<< "$rel_branches"
    [[ "$drift" -eq 0 ]] && ok "trivyignore drift: main accounts for every release/* suppression"
  fi
fi
echo

# --- check 2: version-set consistency ---------------------------------------
echo "2) version-set consistency (Cargo.toml == openapi.rs == Cargo.lock)"
cargo_ver="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
openapi_ver="$(sed -n 's/.*version = "\([0-9][^"]*\)".*/\1/p' backend/src/api/openapi.rs | head -1)"
lock_ver="$(awk '/^name = "artifact-keeper-backend"$/{getline; if ($0 ~ /^version = /){gsub(/version = "|"/,""); print; exit}}' Cargo.lock)"
note "Cargo.toml   = ${cargo_ver:-<none>}"
note "openapi.rs   = ${openapi_ver:-<none>}"
note "Cargo.lock   = ${lock_ver:-<none>}"
if [[ -z "$cargo_ver" || -z "$openapi_ver" || -z "$lock_ver" ]]; then
  bad "could not extract one or more version strings"
elif [[ "$cargo_ver" == "$openapi_ver" && "$cargo_ver" == "$lock_ver" ]]; then
  ok "version set is consistent at $cargo_ver"
else
  bad "version strings disagree -- a partial bump ships a stale version (RELEASING.md step 2)"
fi
echo

# --- check 3: docker-publish health for HEAD (hard when measurable) ---------
echo "3) Docker Publish health for the commit being tagged (HEAD)"
if [[ "${PREFLIGHT_SKIP_DOCKER_HEALTH:-0}" == "1" ]]; then
  note "NOT MEASURED (PREFLIGHT_SKIP_DOCKER_HEALTH=1) -- this check did not run,"
  note "which is not the same as it passing."
elif ! command -v gh >/dev/null 2>&1; then
  note "NOT MEASURED (gh not on PATH) -- this check did not run, which is not"
  note "the same as it passing."
else
  head_sha="$(git rev-parse HEAD 2>/dev/null || true)"
  if [[ -z "$head_sha" ]]; then
    echo "INFRA: could not resolve HEAD" >&2
    infra_exit
  fi
  # Select the run for THIS commit, never "the latest run" (#3338): recency
  # is a proxy that diverges when main has moved, a publish is in flight, or
  # the list API answers stalely -- and the divergence produced a blocking
  # false red on the v1.7.2 cut.
  #
  # head_sha alone is NOT one run, though (#6168). release-promote.yml
  # dispatches docker-publish.yml in PROMOTE mode on main, and a dispatch's
  # head_sha is main's tip at that moment, so the promote of an older
  # certified commit lands on HEAD's sha too. PROMOTE builds and scans
  # nothing while its re-tag job is green; "the newest run for the sha" read
  # it as HEAD's build and failed preflight permanently on e808fdac after the
  # 1.11.14 promote (run 44116256357 over push run 44080746556).
  #
  # So: among the sha's runs ON THE AUDITED BRANCH, newest first by run id,
  # the first run that BUILT decides, red or green; a run still in flight
  # ABOVE it blocks (it cannot be classified until it ends), except a
  # dispatch that has already skipped every image build job, which can build
  # nothing and is passed over like a completed PROMOTE (#6166). Runs older than
  # the deciding build do not matter, in flight or not. A completed dispatch "built nothing"
  # when it lists no jobs (cancelled before starting) or when Security Scan
  # skipped and no job failed (PROMOTE). Security Scan is also skipped when an
  # earlier build job fails, and that failed build stays the verdict. A push
  # run is always the commit's build: a branch push gets one run per commit.
  # On main that run can be REPLACED while it waits (cancelled, zero jobs:
  # main pushes coalesce, #6242); it then decides red here until it is
  # re-run, which the Release Candidate does before dispatching this
  # preflight (`gh run rerun <id>` by hand otherwise).
  #
  # The branch: PREFLIGHT_BRANCH, else a branch-shaped PREFLIGHT_REF. The
  # Release Candidate passes the commit sha as PREFLIGHT_REF
  # (release-candidate.yml, "Dispatch the Release Preflight"), and a detached
  # checkout says HEAD; then the branch is the one the sha's push runs are
  # on, and runs on several branches are INFRA (set PREFLIGHT_BRANCH) rather
  # than a guess. The same sha pushed to another branch or tagged is another
  # build that publishes other tags.
  #
  # `event=push` alone is not the fix: resolve-candidate-publish-run.sh
  # documents how that filter deadlocked a re-tagged release (#3640).
  # shellcheck disable=SC2016 # jq programs, not shell
  if ! runs="$(gh api "repos/$REPO/actions/workflows/docker-publish.yml/runs?head_sha=$head_sha&per_page=50" \
                 --jq '.workflow_runs[] | select(.event != "schedule") | "\(.id) \(.status) \(.event) \(.head_branch)"' 2>/dev/null)"; then
    # gh is present but the query failed (auth, network, API). We could not
    # measure, so we must not render a readiness verdict either way.
    echo "INFRA: could not query Docker Publish runs for $head_sha" >&2
    infra_exit
  fi
  # Newest first by run id, not by the API's answer order.
  runs="$(sort -k1,1nr <<< "$runs")"
  audit_branch="${PREFLIGHT_BRANCH:-${AUDIT_REF#refs/tags/}}"
  audit_branch="${audit_branch#refs/heads/}"
  sec_of() { # <run id> -> the Security Scan conclusion, "?" when unreadable
    gh run view "$1" --repo "$REPO" --json jobs \
      --jq '[.jobs[]|select(.name=="Security Scan")|(.conclusion//"?")]|first//"?"' 2>/dev/null || echo '?'
  }
  # The backend manifest and, where the run has one, the -scanner variant's
  # (#5971): the first that is not success, else success.
  man_of() { # <run id> -> the backend manifest conclusion, "?" when unreadable
    gh run view "$1" --repo "$REPO" --json jobs \
      --jq '[.jobs[]|select(.name|test("^Backend (Scanner Variant )?Multi-Arch Manifest"))|(.conclusion//"skipped")] as $c
            | if ($c|length) == 0 then "?" else ([$c[]|select(. != "success")]|first // "success") end' 2>/dev/null || echo '?'
  }
  green() { [[ "$(sec_of "$1")" == success && "$(man_of "$1")" == success ]]; }
  # built | nothing | ?. A run BUILT when an image build job ran: "Backend (",
  # "Backend Alpine (", "OpenSCAP (" or "Scanner Adapter (" with a conclusion
  # other than skipped (a failed build counts). PROMOTE skips all of them,
  # so a promote that fails in a re-tag job still built nothing. No jobs at
  # all (cancelled before starting) is "nothing"; jobs but none of those
  # names is a shape we don't know: "?" (INFRA), never a guess.
  kind_of() {
    local k
    # shellcheck disable=SC2016 # a jq program, not shell
    k="$(gh run view "$1" --repo "$REPO" --json jobs --jq '
          if (.jobs | length) == 0 then "nothing" else
          [.jobs[] | select(.name | test("^(Backend|Backend Alpine|OpenSCAP|Scanner Adapter) \\("))] as $b
          | if ($b | length) == 0 then "?"
            elif any($b[]; .conclusion != "skipped") then "built"
            else "nothing" end
          end' 2>/dev/null)" || k='?'
    echo "${k:-?}"
  }
  # An IN-FLIGHT dispatch that has already skipped every image build job
  # (#6166). A PROMOTE or floating-tag dispatch skips them the moment its
  # publish-preflight job ends (run 44116256357: 36 s in, then ~2 min of
  # re-tag jobs), and a skipped job never runs, so the run can build nothing
  # whatever happens next. "nothing" only then: no build job listed yet
  # (publish-preflight still running), any build job not completed-skipped,
  # or an unreadable answer all keep the run blocking as before.
  inflight_built_nothing() {
    local k
    # shellcheck disable=SC2016 # a jq program, not shell
    k="$(gh run view "$1" --repo "$REPO" --json jobs --jq '
          [.jobs[] | select(.name | test("^(Backend|Backend Alpine|OpenSCAP|Scanner Adapter) \\("))] as $b
          | if ($b | length) > 0 and all($b[]; .status == "completed" and .conclusion == "skipped")
            then "nothing" else "pending" end' 2>/dev/null)" || k=pending
    [[ "$k" == nothing ]]
  }
  PICK=""
  pick() { # stdin: runs on ONE branch, newest first -> PICK="<id> <status>" or ""
    local c_id c_status c_event
    PICK=""
    while read -r c_id c_status c_event _; do
      [[ -n "$c_id" ]] || continue
      if [[ "$c_status" != "completed" ]]; then
        # In flight: no verdict yet. Blocks below, unless it is a dispatch
        # that has already skipped every build job (#6166): a PROMOTE or
        # floating-tag run on HEAD's sha, which hid the push run's verdict
        # for its two minutes (candidate 44116177519, preflight 44116420573).
        # A push run in flight is always this commit's build and blocks.
        if [[ "$c_event" != push ]] && inflight_built_nothing "$c_id"; then
          note "run $c_id ($c_event, $c_status) has skipped every image build (a PROMOTE or re-tag run in flight); not this commit's build"
          continue
        fi
        PICK="$c_id $c_status"; return
      fi
      if [[ "$c_event" != push ]]; then
        case "$(kind_of "$c_id")" in
          '?') echo "INFRA: could not read job conclusions from run $c_id" >&2
               infra_exit ;;
          nothing) note "run $c_id ($c_event) built nothing (a PROMOTE or re-tag run, or cancelled before any build); not this commit's build"
                   continue ;;
        esac
      fi
      note "run $c_id ($c_event) is the newest build of this sha${1:+ on $1}"
      PICK="$c_id $c_status"; return
    done
  }
  run_info=""
  if [[ -z "$audit_branch" || "$audit_branch" == '?' || "$audit_branch" == HEAD || "$audit_branch" =~ ^[0-9a-f]{7,40}$ ]]; then
    # No branch named. Branches from the push runs; with none (dispatches
    # only), from all the runs.
    inferred="$(awk '$3 == "push" { print $4 }' <<< "$runs" | sort -u)"
    [[ -n "$inferred" ]] || inferred="$(awk 'NF { print $4 }' <<< "$runs" | sort -u)"
    if [[ "$(grep -c . <<< "$inferred")" -le 1 ]]; then
      audit_branch="$inferred"
      [[ -z "$audit_branch" ]] || note "branch not named (ref '${AUDIT_REF}'); the sha's runs are on ${audit_branch}"
    else
      # Built on several branches (e.g. right after a release line is cut
      # from this commit). Fail closed without guessing: READY only if the
      # newest build on EVERY branch is green; otherwise the first one that
      # is not decides. PREFLIGHT_BRANCH (workflow input `branch`) audits one.
      note "branch not named (ref '${AUDIT_REF}') and the sha was built on several branches: $(tr '\n' ' ' <<< "$inferred")"
      note "  -> every branch's newest build must be green; set PREFLIGHT_BRANCH to audit one branch"
      first_bad=""
      while read -r b; do
        pick "$b" <<< "$(awk -v b="$b" '$4 == b' <<< "$runs")"
        [[ -n "$PICK" ]] || continue
        read -r i s <<< "$PICK"
        if [[ "$s" != completed ]] || ! green "$i"; then first_bad="${first_bad:-$PICK}"; fi
        run_info="${run_info:-$PICK}"
      done <<< "$inferred"
      [[ -z "$first_bad" ]] || run_info="$first_bad"
      audit_branch="(several)"
    fi
  fi
  if [[ "$audit_branch" != "(several)" ]]; then
    if [[ -n "$audit_branch" ]]; then
      runs="$(awk -v b="$audit_branch" '$4 == b' <<< "$runs")"
    fi
    pick "$audit_branch" <<< "$runs"
    run_info="$PICK"
  fi
  if [[ -z "$run_info" ]]; then
    # A fourth outcome, distinct from "ran and failed" (#3338): the query
    # succeeded and there is NO run for this commit. The images a tag cut
    # would pin do not exist, so resolve-candidate-digest has nothing to
    # resolve. Not a pass; also not an infra retry.
    bad "no Docker Publish run built HEAD ($(git rev-parse --short HEAD)) -- the images for this commit have NOT been built."
    note "  -> a tag cut from this commit has no manifest to resolve a digest from."
    note "  -> docker-publish.yml skips a commit that touches only markdown other"
    note "     than CHANGELOG.md, or only .beads/** or LICENSE (#3629). A"
    note "     CHANGELOG-only or release-notes commit DOES build, so the usual"
    note "     release-prep tip is covered; another docs-only tip is not."
    note "  -> wait for (or trigger) Docker Publish on this exact commit, then re-run preflight."
  else
    read -r run_id run_status <<< "$run_info"
    if [[ -z "$run_id" || -z "$run_status" ]]; then
      echo "INFRA: unparseable Docker Publish run answer for $head_sha ('$run_info')" >&2
      infra_exit
    fi
    if [[ "$run_status" != "completed" ]]; then
      # In flight is not absent and not green: block and say to wait rather
      # than silently mis-classifying an unfinished measurement (#3338).
      bad "Docker Publish for HEAD is still '$run_status' (run $run_id) -- its verdict does not exist yet."
      note "  -> run: $(printf '%s/actions/runs/%s' "https://github.com/$REPO" "$run_id")"
      note "  -> wait for it to complete, then re-run preflight. Do not tag ahead of the gate."
    elif [[ "$(gh run view "$run_id" --repo "$REPO" --json jobs --jq '.jobs | length' 2>/dev/null)" == 0 ]]; then
      # The commit's push run never started a job: replaced while pending by
      # a newer main push (main pushes coalesce, #6242) or cancelled before
      # a runner took it. Not a failed build and not unmeasurable: there are
      # simply no images yet, and re-running that run builds them.
      bad "Docker Publish for HEAD was cancelled before it built anything (run $run_id) -- this commit has no images."
      note "  -> run: $(printf '%s/actions/runs/%s' "https://github.com/$REPO" "$run_id")"
      note "  -> re-run it (gh run rerun $run_id; a re-run is never replaced again), wait for it, then re-run preflight."
      note "     The Release Candidate does this itself before it dispatches this preflight."
    else
      sec="$(sec_of "$run_id")"
      man="$(man_of "$run_id")"
      note "run $run_id: Security Scan=$sec, Backend Multi-Arch Manifest=$man"
      if [[ "$sec" == "?" || "$man" == "?" ]]; then
        echo "INFRA: could not read job conclusions from run $run_id" >&2
        infra_exit
      elif [[ "$sec" == "success" && "$man" == "success" ]]; then
        ok "this commit's images published cleanly"
      elif [[ "${PREFLIGHT_ALLOW_RED_PUBLISH:-0}" == "1" ]]; then
        warn "Docker Publish for HEAD did NOT cleanly publish the manifest, but"
        warn "PREFLIGHT_ALLOW_RED_PUBLISH=1 was set, so this is not blocking."
        note "  -> whoever set that owns the stall if the cut hits the same gate."
        note "  -> run: $(printf '%s/actions/runs/%s' "https://github.com/$REPO" "$run_id")"
      else
        bad "Docker Publish for HEAD did NOT cleanly publish the manifest -- a tag cut WILL stall on the same gate."
        note "  -> Security Scan hard-gates every multi-arch manifest, which gates"
        note "     resolve-candidate-digest, which gates the whole release chain."
        note "  -> run: $(printf '%s/actions/runs/%s' "https://github.com/$REPO" "$run_id")"
        note "  -> fix it on main and let Docker Publish go green before tagging (#3039, #3307)."
        note "  -> PREFLIGHT_ALLOW_RED_PUBLISH=1 overrides this deliberately; do not use it to retry a red away."
      fi
    fi
  fi
fi
echo

# --- check 4: version-pinned image collision --------------------------------
#
# The components are read from scripts/ci/version-pinned-components.txt, one
# row per component as `<version file>|<image name suffix>|<source paths>`.
# The source paths MUST mirror the paths the publish job diffs, or this check
# and the gate it predicts disagree.
#
# The table lives in a file rather than here because check-version-pin-bump.sh
# asks THE SAME QUESTION at PR time (#3754) and has to be looking at the same
# components. Two copies of a list whose whole job is to mirror a third thing
# is a list that rots; this one has a single reader-agnostic source.
echo "4) version-pinned image tags (VERSION file vs published image)"
COMPONENTS_FILE="${VERSION_PINNED_COMPONENTS_FILE:-$ROOT/scripts/ci/version-pinned-components.txt}"
TAG_STATE_CMD="${PREFLIGHT_TAG_STATE_CMD:-.github/scripts/registry-tag-state.sh}"
TAG_REVISION_CMD="${PREFLIGHT_TAG_REVISION_CMD:-.github/scripts/registry-tag-revision.sh}"

# Populate VERSION_PINNED_COMPONENTS from $COMPONENTS_FILE. Returns non-zero
# when the table cannot be read or carries a malformed row -- an unreadable
# table is not an empty one, and silently checking nothing is the one outcome
# this whole check exists to prevent.
VERSION_PINNED_COMPONENTS=()
load_version_pinned_components() {
  local line
  [[ -r "$COMPONENTS_FILE" ]] || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    # `if` rather than `[[ ... ]] && continue`: the latter is an AND-list that
    # returns 1 on a data line, which under `set -e` would abort the script
    # anywhere this function is called outside a condition context.
    if [[ "$line" =~ ^[[:space:]]*(#|$) ]]; then continue; fi
    [[ "$line" == *"|"*"|"* ]] || return 1
    VERSION_PINNED_COMPONENTS+=("$line")
  done < "$COMPONENTS_FILE"
  [[ ${#VERSION_PINNED_COMPONENTS[@]} -gt 0 ]]
}

if [[ "${PREFLIGHT_SKIP_VERSION_PIN:-0}" == "1" ]]; then
  note "NOT MEASURED (PREFLIGHT_SKIP_VERSION_PIN=1) -- this check did not run,"
  note "which is not the same as it passing."
elif [[ ! -x "$TAG_STATE_CMD" || ! -x "$TAG_REVISION_CMD" ]]; then
  echo "INFRA: registry probe scripts not found/executable ($TAG_STATE_CMD, $TAG_REVISION_CMD)" >&2
  infra_exit
elif ! load_version_pinned_components; then
  echo "INFRA: could not read the version-pinned component table ($COMPONENTS_FILE)" >&2
  infra_exit
else
  for component in "${VERSION_PINNED_COMPONENTS[@]}"; do
    IFS='|' read -r vfile suffix srcpaths <<< "$component"
    read -r -a srcarr <<< "$srcpaths"
    if [[ ! -f "$vfile" ]]; then
      warn "no $vfile -- skipping this component"
      continue
    fi
    pinned="$(tr -d '[:space:]' < "$vfile")"
    image="${REPO}${suffix}"
    if [[ -z "$pinned" ]]; then
      bad "$vfile is empty -- the publish job cannot derive a tag from it"
      continue
    fi

    state="$("$TAG_STATE_CMD" ghcr.io "$image" "$pinned" 2>/dev/null || true)"
    note "$image:$pinned -> $state"
    case "$state" in
      absent)
        ok "$vfile pins $pinned, which is unpublished -- the cut will create it"
        continue
        ;;
      present) ;;
      *)
        # Includes `indeterminate` and an empty/absent probe answer. We could
        # not read the registry, so we must not render a verdict either way.
        echo "INFRA: could not determine whether $image:$pinned is published (got '${state:-<no answer>}')" >&2
        infra_exit
        ;;
    esac

    # Published. Whether that is fine depends entirely on whether this commit
    # would rebuild it from different sources.
    rev="$("$TAG_REVISION_CMD" ghcr.io "$image" "$pinned" 2>/dev/null || true)"
    if [[ "$rev" == "none" ]]; then
      bad "$image:$pinned is published but carries no source-revision annotation"
      note "  -> the publish job fails closed on this (\"provenance missing\") and"
      note "     demands a $vfile bump; it will do the same on the tag."
      continue
    fi
    if [[ ! "$rev" =~ ^[0-9a-f]{40}$ ]]; then
      echo "INFRA: could not read the source revision of $image:$pinned (got '${rev:-<no answer>}')" >&2
      infra_exit
    fi

    # A shallow checkout will not have the published commit; fetch just it.
    if ! git cat-file -e "${rev}^{commit}" 2>/dev/null; then
      git fetch --no-tags --depth=1 origin "$rev" >/dev/null 2>&1 || true
    fi
    if ! git cat-file -e "${rev}^{commit}" 2>/dev/null; then
      echo "INFRA: $image:$pinned names commit $rev, which could not be fetched" >&2
      infra_exit
    fi

    if git diff --quiet "$rev" HEAD -- "${srcarr[@]}"; then
      ok "$vfile pins $pinned and its sources are unchanged since $(git rev-parse --short "$rev")"
    else
      bad "$image:$pinned is already published from $(git rev-parse --short "$rev"), but its sources CHANGED here."
      note "  -> exact version tags are never republished, so the tag's Docker"
      note "     Publish will fail, skip every remaining manifest, and stall the"
      note "     whole release chain at resolve-candidate-digest."
      note "  -> bump $vfile before tagging. Changed paths:"
      while IFS= read -r f; do [[ -n "$f" ]] && note "       $f"; done < <(
        git diff --name-only "$rev" HEAD -- "${srcarr[@]}"
      )
      note "  -> neither a main build nor an -rc.N tag can catch this: the publish"
      note "     job only checks the exact tag on a clean refs/tags/v* ref."
    fi
  done
fi
echo

# --- check 5: CHANGELOG <-> commit reconciliation (issue #3537) --------------
#
# Checks 1-4 ask whether the release will BUILD. This one asks whether it will
# be DESCRIBED correctly, which is the failure mode that actually shipped:
# four of the last eight releases carried wrong bookkeeping, every one found
# by a human days later.
#
#   v1.7.1      no curated notes file existed, so release.yml fell back to
#               generate_release_notes -- and auto-notes do not promote the
#               CHANGELOG, so 8 entries that had already SHIPPED stayed under
#               [Unreleased], including an upgrade note that told operators to
#               act "before upgrading to 1.7.2" when they had been exposed for
#               a week (#3318).
#   post-1.7.3  a PR merged ~5h after the tag filed its bullet under
#               `## [1.7.3]`, so the published notes claim a fix that release
#               does not contain.
#   1.7.5 prep  the [Unreleased] heading was renamed without a fresh one being
#               opened; four later PRs merged into the released section with
#               no conflict (#3433).
#   v1.8.1      the two scanner-CVE fixes that unblocked the publish were
#               filed under [Unreleased] instead of [1.8.1].
#
# Nothing caught any of them because the only automated check asserts that a
# `## [X.Y.Z]` heading exists and is non-empty. A heading can exist, be
# non-empty, and describe a different release.
#
# The assertion here is two-way over the PENDING (`## [Unreleased]`) section
# and the commit range `<previous stable tag>..HEAD`:
#
#   forward   every entry's PRIMARY issue reference -- the first `#NNNN` on
#             its top-level `- ` line -- must be accounted for by the range.
#             An entry whose work is not in the range is describing some other
#             release (the v1.7.1 and v1.8.1 shapes: entries left behind after
#             their commits shipped).
#   backward  every merged PR in the range must be cited by the section,
#             either by its own number or by an issue it closes. A commit in
#             the range that the section does not mention is undocumented work
#             (the post-1.7.3 shape: the bullet went into the wrong section, so
#             the pending one no longer covers its commit).
#
# FRAGMENTS. Entries are now written one file per PR under
# changes/unreleased/ and assembled into CHANGELOG.md only by the release prep
# (scripts/release/assemble-changelog.sh). Until then they ARE the pending
# section, so they are rendered exactly as the assembler would render them --
# same helper, scripts/ci/changelog-fragments.py -- and reconciled alongside
# whatever is under `## [Unreleased]` (bullets from PRs opened before
# fragments existed). A fragment the helper rejects cannot be assembled, so it
# is blocking here too. Fragments still present AFTER the prep has written the
# `## [X.Y.Z]` section are merged work that the section does not describe;
# that is reported, not blocked, because the remedy (`assemble-changelog.sh
# --append`) is a bookkeeping edit the operator should see and choose.
#
# Only the FIRST reference on a bullet is required to resolve. Entries here
# routinely cite prior issues for context -- the current pending section names
# 58 distinct issues across 25 bullets -- and demanding that every one of them
# be in the range would make the check unusable noise. The first reference is
# the one the entry is about.
#
# Resolution needs the API because CHANGELOG entries cite ISSUE numbers while
# squash-merge subjects carry PR numbers: `#3373` in the changelog is PR
# `#3526` in the log. One batched GraphQL query maps every PR in the range to
# the issues it closes, which the repository's linked-issue gate guarantees
# are present. That is a single call, ~1s, well inside the budget.
#
# Release-hygiene commits are exempt from the backward direction: they are
# real commits that deliberately carry no user-facing entry. The set lives in
# scripts/ci/release-commit-exemptions.sh and is shared verbatim with the
# release-branch gate's path C (#3829) -- a commit that satisfies one gate now
# satisfies the other, which two round trips on the 1.9.1 cut paid for. Each
# rule is a subject pattern AND a path set, so it stays reviewable and an
# exemption cannot be claimed by title alone.
#
# Outcomes follow the same discipline as checks 3 and 4 -- an answer we could
# not obtain is not an answer:
#   * skipped (PREFLIGHT_SKIP_CHANGELOG_RECON=1)   -> note, not blocking
#   * `gh` absent, or the GraphQL query failed     -> INFRA, exit 2
#   * no previous stable tag reachable from HEAD   -> INFRA, exit 2
#     (a shallow clone without tags cannot bound the range; fetch tags)
#   * no `## [Unreleased]` section                 -> blocking, exit 1
#   * an unreconciled entry or commit              -> blocking, exit 1
echo "5) CHANGELOG <-> commit reconciliation for the pending section"
if [[ "${PREFLIGHT_SKIP_CHANGELOG_RECON:-0}" == "1" ]]; then
  note "NOT MEASURED (PREFLIGHT_SKIP_CHANGELOG_RECON=1) -- this check did not run,"
  note "which is not the same as it passing."
elif [[ ! -f CHANGELOG.md ]]; then
  echo "INFRA: no CHANGELOG.md at the repo root" >&2
  infra_exit
elif ! command -v gh >/dev/null 2>&1; then
  # Deliberately INFRA rather than a note: unlike checks 3 and 4 there is no
  # partial answer to give. Without the issue<->PR map every entry looks
  # unreconciled, so a "soft" version of this check would either spray false
  # positives or quietly pass.
  echo "INFRA: gh is not on PATH; the issue<->PR map cannot be built" >&2
  infra_exit
else
  prev_tag="${PREFLIGHT_PREV_TAG:-}"
  if [[ -z "$prev_tag" ]]; then
    prev_tag="$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' \
                  --exclude '*-*' HEAD 2>/dev/null || true)"
  fi
  if [[ -z "$prev_tag" ]]; then
    echo "INFRA: no previous stable tag is reachable from HEAD -- cannot bound the" >&2
    echo "       commit range. Run 'git fetch --tags' and retry." >&2
    infra_exit
  fi
  note "range: ${prev_tag}..HEAD"

  # THE PENDING SECTIONS. `## [Unreleased]` plus every `## [X.Y.Z]` section
  # whose version is NEWER than the previous stable tag.
  #
  # The second half is load-bearing, and getting it wrong makes the check
  # useless at the moment it matters most. Preflight is RELEASING.md step 1
  # and the CHANGELOG promotion is step 3, so most runs see everything under
  # `[Unreleased]` -- but a run made after the promotion and before the tag
  # (the last chance to catch anything) sees the same work under a `## [X.Y.Z]`
  # heading for a version that has not shipped. Reconciling against
  # `[Unreleased]` alone would then report every commit in the range as
  # undocumented. Replayed against the v1.7.1 cut, that is 27 false failures
  # next to the one true one.
  #
  # "Newer than the previous stable tag" is decided locally by numeric
  # comparison rather than by asking whether a tag exists, so the answer does
  # not depend on fetch state or on a network call.
  prev_ver="${prev_tag#v}"
  pending="$(awk -v prev="$prev_ver" '
    function newer(a, b,   ai, bi, i, x, y) {
      split(a, ai, "."); split(b, bi, ".")
      for (i = 1; i <= 3; i++) {
        x = ai[i] + 0; y = bi[i] + 0
        if (x > y) return 1
        if (x < y) return 0
      }
      return 0
    }
    /^## \[/ {
      inside = 0
      if ($0 ~ /^## \[Unreleased\]/) {
        inside = 1
      } else if (match($0, /^## \[[0-9]+\.[0-9]+\.[0-9]+\]/)) {
        if (newer(substr($0, RSTART + 4, RLENGTH - 5), prev)) inside = 1
      }
      next
    }
    inside { print }' CHANGELOG.md)"
  pending_headings="$(awk -v prev="$prev_ver" '
    function newer(a, b,   ai, bi, i, x, y) {
      split(a, ai, "."); split(b, bi, ".")
      for (i = 1; i <= 3; i++) {
        x = ai[i] + 0; y = bi[i] + 0
        if (x > y) return 1
        if (x < y) return 0
      }
      return 0
    }
    /^## \[Unreleased\]/ { print; next }
    match($0, /^## \[[0-9]+\.[0-9]+\.[0-9]+\]/) {
      if (newer(substr($0, RSTART + 4, RLENGTH - 5), prev)) print
    }' CHANGELOG.md | tr '\n' ' ')"
  note "pending sections: ${pending_headings:-<none>}"

  # The unassembled fragments, rendered as the cut would render them.
  frag_dir="changes/unreleased"
  frag_tool="${_preflight_here}/changelog-fragments.py"
  frag_count=0
  frag_ok=1
  if [[ -d "$frag_dir" ]]; then
    frag_count="$(find "$frag_dir" -maxdepth 1 -type f -name '*.md' | wc -l | tr -d ' ')"
  fi
  if [[ "$frag_count" -gt 0 ]]; then
    if [[ ! -f "$frag_tool" ]] || ! command -v python3 >/dev/null 2>&1; then
      echo "INFRA: ${frag_dir}/ holds ${frag_count} fragment(s) but ${frag_tool} or python3 is missing;" >&2
      echo "       the pending entries cannot be read." >&2
      infra_exit
    fi
    if frag_rendered="$(python3 "$frag_tool" render-fragments --dir "$frag_dir" 2>/dev/null)"; then
      pending="${pending}"$'\n'"${frag_rendered}"
      note "pending fragments: ${frag_count} in ${frag_dir}/"
    else
      frag_ok=0
      bad "${frag_dir}/ holds fragment(s) the assembler rejects, so the cut cannot render them:"
      python3 "$frag_tool" validate --dir "$frag_dir" 2>&1 | sed 's/^/    /' || true
      note "  -> fix them (python3 scripts/ci/changelog-fragments.py validate)."
    fi
    if [[ "$frag_ok" -eq 1 && "$pending_headings" == *"## ["[0-9]* ]]; then
      note "  ! ${frag_count} fragment(s) are still in ${frag_dir}/ although a pending"
      note "    '## [X.Y.Z]' section has been written: they describe merged work that the"
      note "    release notes will not carry. Fold them in with"
      note "    'scripts/release/assemble-changelog.sh --append <X.Y.Z>' before tagging."
    fi
  fi

  if ! grep -q '^## \[Unreleased\]' CHANGELOG.md; then
    bad "CHANGELOG.md has no '## [Unreleased]' section -- there is nothing to reconcile."
    note "  -> a release prep must open a fresh empty one above the promoted"
    note "     heading (RELEASING.md step 3, #3433)."
  else
    # Every reference anywhere in the section (used for the backward
    # direction: a bullet may cite its PR in prose rather than in the lead).
    pending_refs="$(printf '%s\n' "$pending" | grep -oE '#[0-9]{2,6}' | tr -d '#' | sort -u || true)"
    # The PRIMARY reference of each entry: the first `#NNNN` on a top-level
    # `- ` line. Continuation paragraphs are indented, so they are not entries.
    #
    # `### Sponsors` and `### Thank You` are skipped. They are mandatory in
    # every section (CLAUDE.md "Changelog and Release Notes") and their bullets
    # cite the issue a reporter FILED -- which is a credit, not a claim that
    # the work is in this range, and may name an issue closed long ago.
    primary_refs="$(printf '%s\n' "$pending" \
      | awk '/^### / { skip = ($0 ~ /^### (Sponsors|Thank You)/) ; next }
             !skip && /^- / { if (match($0, /#[0-9][0-9]+/)) print substr($0, RSTART + 1, RLENGTH - 1) }' \
      | sort -u || true)"

    subjects="$(git log --format='%s' "${prev_tag}..HEAD" 2>/dev/null || true)"
    # `<sha> <subject>` for the same range: the exemption rules read the
    # commit's changed paths, not just its subject, so the backward direction
    # needs the sha behind each PR number.
    range_log="$(git log --format='%H %s' "${prev_tag}..HEAD" 2>/dev/null || true)"
    # Squash-merge subjects end in `(#NNNN)`; that is the PR number.
    range_prs="$(printf '%s\n' "$subjects" | grep -oE '\(#[0-9]+\)$' | tr -d '(#)' | sort -u || true)"
    # Anything a commit message mentions at all also counts as accounted for
    # in the forward direction -- a bullet whose lead names the issue a commit
    # body cites is describing work that is genuinely in the range.
    mentioned="$(git log --format='%s%n%b' "${prev_tag}..HEAD" 2>/dev/null \
      | grep -oE '#[0-9]{2,6}' | tr -d '#' | sort -u || true)"

    # One batched GraphQL query: PR number -> the issues it closes. The
    # repository's linked-issue gate means this is populated for every PR that
    # is not explicitly exempted, which is what makes the mapping reliable
    # enough to gate on.
    #
    # The lookup is `issueOrPullRequest`, not `pullRequest`: a commit
    # rebase-merged onto a release line keeps its cherry-picked subject, which
    # can end in the ISSUE number it fixes (`... (#4933)`). `pullRequest` on
    # an issue number is a NOT_FOUND error that fails the whole query; here an
    # issue resolves to an empty object, is left out of the map, and is still
    # in range_prs, so an entry citing that issue accounts for the commit.
    #
    # A merged PR can also stop resolving at all: when its author's account is
    # deleted GitHub answers its number with NOT_FOUND (#6407 since
    # 2026-11-21). One such alias used to fail the whole query and leave check
    # 5 INFRA on main. GraphQL still returns `data` for every other alias next
    # to the `errors`, so the response is read in full: a NOT_FOUND on a PR
    # alias whose value is null is tolerated and reported by number below;
    # any other error, or a response with no `data.repository`, is still
    # INFRA. An unresolvable PR keeps its place in range_prs, so it is
    # reconciled by PR number and commit paths, just without closing issues.
    closes_map=""
    unresolvable_prs=""
    if [[ -n "$range_prs" ]]; then
      if ! command -v jq >/dev/null 2>&1; then
        echo "INFRA: jq is required to read the PR->closing-issue map for ${prev_tag}..HEAD" >&2
        infra_exit
      fi
      gql="query{repository(owner:\"${REPO%%/*}\",name:\"${REPO##*/}\"){"
      idx=0
      gql_prs=()
      while IFS= read -r p; do
        [[ -z "$p" ]] && continue
        gql+=" p${idx}: issueOrPullRequest(number:${p}){... on PullRequest{number closingIssuesReferences(first:20){nodes{number}}}}"
        gql_prs[idx]="$p"
        idx=$((idx + 1))
      done <<< "$range_prs"
      gql+="}}"
      # gh exits non-zero whenever `errors` is present, and then prints the
      # raw body without applying --jq, so the body is taken as is and judged
      # here rather than by gh's exit code alone.
      gql_rc=0
      gql_body="$(gh api graphql -f query="$gql" 2>/dev/null)" || gql_rc=$?
      # One line per finding: `MAP <pr>:<issues>`, `GONE <alias>` (a tolerated
      # NOT_FOUND) or `BAD <reason>` (anything that must fail closed).
      # shellcheck disable=SC2016 # a jq program, not shell
      gql_lines="$(printf '%s' "$gql_body" | jq -r '
        if type != "object" then "BAD the response is not a JSON object"
        elif (.data.repository | type) != "object" then
          "BAD no data.repository: \([.errors[]?.message] | join("; "))"
        else
          ((.errors // [])[] as $e
           | if $e.type == "NOT_FOUND"
                and ($e.path | type) == "array" and ($e.path | length) == 2
                and $e.path[0] == "repository"
                and ($e.path[1] | type) == "string" and ($e.path[1] | test("^p[0-9]+$"))
                and .data.repository[$e.path[1]] == null
             then "GONE \($e.path[1])"
             else "BAD \($e.type // "untyped error"): \($e.message // "")"
             end),
          (if $gql_rc_nonzero and ((.errors // []) | length) == 0
           then "BAD gh exited non-zero with no GraphQL errors" else empty end),
          (.data.repository | to_entries[] | select(.value.number != null)
           | "MAP \(.value.number):\([.value.closingIssuesReferences.nodes[].number] | join(","))")
        end' --argjson gql_rc_nonzero "$([[ $gql_rc -ne 0 ]] && echo true || echo false)" 2>/dev/null)" \
        || gql_lines="BAD the response is not valid JSON (gh exit ${gql_rc})"
      # jq reads an empty body as no input at all and prints nothing, which
      # would pass for an empty map.
      [[ -z "${gql_body//[[:space:]]/}" ]] && gql_lines="BAD empty response (gh exit ${gql_rc})"
      if printf '%s\n' "$gql_lines" | grep -q '^BAD '; then
        echo "INFRA: could not resolve the PR->closing-issue map for ${prev_tag}..HEAD" >&2
        printf '%s\n' "$gql_lines" | sed -n 's/^BAD /       /p' | head -5 >&2
        infra_exit
      fi
      closes_map="$(printf '%s\n' "$gql_lines" | sed -n 's/^MAP //p')"
      while IFS= read -r alias; do
        [[ -z "$alias" ]] && continue
        unresolvable_prs+="${gql_prs[${alias#p}]}"$'\n'
      done < <(printf '%s\n' "$gql_lines" | sed -n 's/^GONE //p')
      unresolvable_prs="$(printf '%s' "$unresolvable_prs" | grep -E '^[0-9]+$' | sort -un || true)"
      if [[ -n "$unresolvable_prs" ]]; then
        note "unresolvable PRs (deleted or inaccessible): $(printf '%s\n' "$unresolvable_prs" | sed 's/^/#/' | paste -sd, - | sed 's/,/, /g')"
        note "  -> GitHub answers these numbers with NOT_FOUND, so their closing issues are"
        note "     unknown; each is still reconciled by its PR number and changed paths."
      fi
    fi
    closing_issues="$(printf '%s\n' "$closes_map" | cut -d: -f2 | tr ',' '\n' \
      | grep -E '^[0-9]+$' | sort -u || true)"
    accounted="$(printf '%s\n%s\n%s\n' "$range_prs" "$closing_issues" "$mentioned" \
      | grep -E '^[0-9]+$' | sort -u || true)"

    # -- forward: entries whose primary reference is not in the range --------
    unresolved=""
    if [[ -n "$primary_refs" ]]; then
      unresolved="$(grep -Fxv -f <(printf '%s\n' "$accounted") \
                      <(printf '%s\n' "$primary_refs") || true)"
    fi
    if [[ -n "$unresolved" ]]; then
      bad "pending CHANGELOG entries reference work that is NOT in ${prev_tag}..HEAD:"
      while IFS= read -r u; do
        [[ -z "$u" ]] && continue
        note "  - #$u  $(printf '%s\n' "$pending" | grep -m1 -F "#$u" | cut -c1-90)"
      done <<< "$unresolved"
      note "  -> either the entry belongs to an already-released section (it was"
      note "     left behind when its commits shipped -- the v1.7.1 and v1.8.1"
      note "     shape), or its lead reference is wrong."
    fi

    # -- a PR and its full revert, both in range, cancel out (#6363) --------
    # Neither one ships: the tree at HEAD is as if both never merged, so
    # neither can carry an entry, and every cut that held such a pair used to
    # need a hand-written citation PR (#6251 for 1.12.2). A pair cancels only
    # when the revert is the EXACT inverse of the reverted PR's diff, checked
    # with `git patch-id`, so a partial back-out (#6235 shape) still needs its
    # own entry. Candidates are the commit `git revert` names ("This reverts
    # commit <sha>.") and, for a `Revert "..."` subject or a body that says
    # revert / back out, every in-range PR number the commit cites.
    #   cancelled: `<pr> <partner pr>` per line, both directions. A PR is in at
    #   most one pair.
    cancelled=""
    patch_id() { # <from> <to>: the stable patch-id of `git diff <from> <to>`
      git diff "$1" "$2" 2>/dev/null | git patch-id --stable 2>/dev/null | cut -d' ' -f1
    }
    while IFS= read -r rline; do
      [[ -z "$rline" ]] && continue
      rsha="${rline%% *}"
      rsubj="${rline#* }"
      [[ "$rsubj" =~ \(#([0-9]+)\)$ ]] || continue
      rpr="${BASH_REMATCH[1]}"
      rbody="$(git log -1 --format=%b "$rsha" 2>/dev/null || true)"
      targets=""
      while IFS= read -r tsha; do
        [[ -z "$tsha" ]] && continue
        tline="$(printf '%s\n' "$range_log" | grep -m1 "^${tsha}" || true)"
        [[ -n "$tline" ]] && targets+="${tline%% *}"$'\n'
      done < <(printf '%s\n' "$rbody" | grep -oE 'This reverts commit [0-9a-f]{7,40}' | awk '{print $4}')
      # loud: the commit says it is a revert or back-out, so a near miss is
      # worth reporting. A body that merely mentions a revert is checked, but
      # a mismatch there is silent.
      loud=0
      if [[ -n "$targets" ]] || printf '%s\n' "$rsubj" | grep -qiE '^revert "|revert|back(ed|s|ing)?[ -]?out'; then
        loud=1
      fi
      if [[ "$loud" -eq 1 ]] || printf '%s\n' "$rbody" | grep -qiE 'revert|back(ed|s|ing)?[ -]?out'; then
        while IFS= read -r tpr; do
          [[ -z "$tpr" || "$tpr" == "$rpr" ]] && continue
          tline="$(printf '%s\n' "$range_log" | grep -m1 -E "\\(#${tpr}\\)\$" || true)"
          [[ -n "$tline" ]] && targets+="${tline%% *}"$'\n'
        done < <(printf '%s\n%s\n' "${rsubj% (#*}" "$rbody" | grep -oE '#[0-9]{2,6}' | tr -d '#' | sort -u)
      fi
      while IFS= read -r tsha; do
        [[ -z "$tsha" || "$tsha" == "$rsha" ]] && continue
        tsubj="$(printf '%s\n' "$range_log" | grep -m1 "^${tsha} " | cut -d' ' -f2-)"
        [[ "$tsubj" =~ \(#([0-9]+)\)$ ]] || continue
        tpr="${BASH_REMATCH[1]}"
        fwd="$(patch_id "${tsha}^" "$tsha")"
        inv="$(patch_id "$rsha" "${rsha}^")"
        if [[ -n "$fwd" && "$fwd" == "$inv" ]]; then
          # A PR pairs at most once. The log is newest first, so a reapply
          # (a revert of the revert) pairs with the revert, and the original
          # PR, whose change ships again, still needs its entry.
          if printf '%s' "$cancelled" | grep -qE "^(${tpr}|${rpr}) "; then
            continue
          fi
          cancelled+="${tpr} ${rpr}"$'\n'"${rpr} ${tpr}"$'\n'
        elif [[ "$loud" -eq 1 ]]; then
          note "  ! #${rpr} backs out #${tpr} only in part (its diff is not the exact inverse),"
          note "    so both still need an entry."
        fi
      done < <(printf '%s' "$targets" | sort -u)
    done <<< "$range_log"

    # -- backward: commits in the range that the section does not mention ----
    undocumented=0
    exempted=0
    backed_out=0
    while IFS= read -r p; do
      [[ -z "$p" ]] && continue
      # Anchored at the end: a revert's subject also holds the reverted PR's
      # `(#N)` (`Revert "x (#107)" (#108)`), and must not be taken for #107.
      subj="$(printf '%s\n' "$subjects" | grep -m1 -E "\\(#${p}\\)\$" || true)"
      sha="$(printf '%s\n' "$range_log" | grep -m1 -E "\\(#${p}\\)\$" | cut -d' ' -f1 || true)"
      # Deliberately narrow, and identical to the release-branch gate's path C
      # (#3829): a release prep, a changelog-only commit, a dependency bump or
      # a CI/workflow-only commit -- each confined to its own path set -- are
      # the only shapes that legitimately carry no user-facing entry.
      #
      # `docs(changelog):` is exempt because it cannot satisfy this check even
      # in principle. Cutting 1.8.2, #3613 merged after the pending section was
      # written, so this check correctly blocked; the fix (#3624) added the
      # missing entry -- and then blocked the cut itself, because a commit that
      # adds a CHANGELOG entry is a commit in range with no entry describing
      # it. Writing one produces another such commit, and so on. The exemption
      # is safe for the same reason `chore(release):` is: the commit's content
      # IS the bookkeeping, so there is nothing it could omit.
      partner="$(printf '%s' "$cancelled" | awk -v p="$p" '$1 == p { print $2; exit }')"
      if [[ -n "$partner" ]]; then
        backed_out=$((backed_out + 1))
        note "  ~ #$p cancels out with #${partner} (a full revert, both in range; neither ships): $(printf '%s' "$subj" | cut -c1-60)"
        # Not a failure: an entry for a change that does not ship is worth a
        # look, but a hand-written note about the back-out is legitimate.
        for candidate in "$p" $(printf '%s\n' "$closes_map" | grep -m1 "^${p}:" | cut -d: -f2 | tr ',' ' '); do
          [[ -z "$candidate" ]] && continue
          if printf '%s\n' "$primary_refs" | grep -qx "$candidate"; then
            note "    ! warning: a pending entry still leads with #${candidate}, but #$p was backed out"
            note "      in this range; drop the entry unless it describes the back-out."
            break
          fi
        done
        continue
      fi
      exempt_detail=""
      if [[ -n "$sha" ]]; then
        # The verdict comes back in globals, never through a command
        # substitution: a subshell would drop the detail this loop prints.
        rc5=0
        release_commit_exemption "$sha" "$subj" || rc5=$?
        if [[ "$rc5" -eq 2 ]]; then
          echo "INFRA: ${RELEASE_EXEMPTION_DETAIL}" >&2
          infra_exit
        fi
        if [[ "$rc5" -eq 0 ]]; then
          exempted=$((exempted + 1))
          note "  ~ #$p exempt (${RELEASE_EXEMPTION_LABEL}): $(printf '%s' "$subj" | cut -c1-70)"
          continue
        fi
        # Only a NEAR MISS is worth repeating back: a commit whose subject
        # claimed an exemption its changed paths do not earn is the case the
        # old subject-only rule waved through and the branch gate refused.
        [[ -n "$RELEASE_EXEMPTION_RULE" ]] && exempt_detail="$RELEASE_EXEMPTION_DETAIL"
      fi
      cited=0
      pr_issues="$(printf '%s\n' "$closes_map" | grep -m1 "^${p}:" | cut -d: -f2 | tr ',' '\n' || true)"
      for candidate in "$p" $pr_issues; do
        [[ -z "$candidate" ]] && continue
        if printf '%s\n' "$pending_refs" | grep -qx "$candidate"; then cited=1; break; fi
      done
      if [[ "$cited" -eq 0 ]]; then
        if [[ "$undocumented" -eq 0 ]]; then
          bad "commits in ${prev_tag}..HEAD are not described by the pending section:"
        fi
        undocumented=$((undocumented + 1))
        note "  - #$p  $(printf '%s' "$subj" | cut -c1-90)"
        [[ -n "$exempt_detail" ]] && note "        not exempt: ${exempt_detail}"
      fi
    done <<< "$range_prs"
    if [[ "$undocumented" -gt 0 ]]; then
      note "  -> add a fragment under changes/unreleased/ (changes/README.md), or check whether the entry"
      note "     was filed under an ALREADY RELEASED heading (the post-1.7.3 shape:"
      note "     a PR merged after the tag anchored on the released section)."
      note "  -> exempt (and nothing else is; the release-branch gate's path C"
      note "     applies exactly the same rules, #3829):"
      release_exemption_rules_text | sed 's/^/    /'
    fi

    if [[ -z "$unresolved" && "$undocumented" -eq 0 ]]; then
      ok "pending sections reconcile with ${prev_tag}..HEAD ($(printf '%s\n' "$primary_refs" | grep -c . || true) distinct entry references, $(printf '%s\n' "$range_prs" | grep -c . || true) merged PRs, $exempted exempt, $backed_out backed out$([[ -n "$unresolvable_prs" ]] && printf ', %s unresolvable' "$(printf '%s\n' "$unresolvable_prs" | grep -c .)"))"
    fi
  fi
fi
echo

# --- check 6: the curated notes for the version being cut are finished -------
#
# release.yml publishes `.github/release-notes/<version>.md` verbatim as the
# Release body, and release prep may commit that file well before the cut
# (the 1.11.0 notes were drafted early, #4468). Unfinished items in a draft are
# marked `TODO` -- usually inside `<!-- -->`, which GitHub does not render -- so
# a forgotten draft would publish with the gaps invisible: no reader would see
# the TODO, only the missing paragraph. Any uppercase `TODO` or `DRAFT` word in
# the notes for the version Cargo.toml names blocks the cut.
#
# No notes file yet is reported, not blocked: until the prep PR bumps the
# version this check is looking at the previous release's notes or none, and
# the absence of a file for a stable tag is already refused by release.yml and
# the candidate's bookkeeping assertion (#3537).
echo "6) curated release notes for the version being cut are finished"
notes_ver="${cargo_ver:-}"
if [[ -z "$notes_ver" ]]; then
  note "no Cargo.toml version to look up (check 2 reported it); skipped."
else
  notes_file=".github/release-notes/${notes_ver}.md"
  if [[ ! -f "$notes_file" ]]; then
    note "${notes_file} does not exist yet; nothing to check (release.yml refuses a stable tag without it)."
  else
    unfinished="$(grep -nwE 'TODO|DRAFT' "$notes_file" || true)"
    if [[ -n "$unfinished" ]]; then
      bad "${notes_file} still has unfinished markers; it is published verbatim as the Release body:"
      printf '%s\n' "$unfinished" | head -20 | cut -c1-110 | sed 's/^/    line /'
      note "  -> resolve each TODO/DRAFT (an HTML comment hides it from readers, not from this check)."
    else
      ok "${notes_file} has no TODO or DRAFT markers"
    fi
  fi
fi
echo

# --- check 7: every closed bug in the milestone has an end-to-end proof ------
#
# Every bug fix must land with an end-to-end proof in artifact-keeper-test, or
# an exemption that says why it cannot (CONTRIBUTING.md, "End-to-end proof for
# bug fixes"). The PR-time check (require-e2e-proof.yml) can be satisfied
# before the tier is wired, and a fix may merge before its test PR, so this is
# the backstop: scripts/ci/check-e2e-proof.py milestone lists every closed
# type:bug issue in the milestone named by the Cargo.toml version and needs,
# for each, a tier that COVERS it and is wired into the release gate at the
# tests ref, a suite its closing PR names, a row in
# scripts/ci/e2e-exemptions.tsv, or an exemption on the closing PR. An issue
# still labelled needs-e2e-test (deferred at PR time) blocks.
#
# The tests ref is the same-named artifact-keeper-test branch: main for main,
# release/X.Y.x for a maintenance line (the line's gate runs that branch).
#
# ADVISORY BY DEFAULT while the 1.12.0 backfill lands: PREFLIGHT_E2E_PROOF_MODE
#   advisory (default)  report the findings as [warn]; never blocks, never INFRA
#   enforce             missing proof -> blocking (exit 1); could not
#                       measure -> INFRA (exit 2), the same contract as 3-5
# To make it blocking, change the default below to `enforce` (or set the
# variable in release-preflight.yml).
# Other overrides: PREFLIGHT_SKIP_E2E_PROOF=1 (do not run), PREFLIGHT_E2E_MILESTONE
# (default: Cargo.toml version without a pre-release suffix), PREFLIGHT_TESTS_REF,
# PREFLIGHT_TESTS_DIR (a local artifact-keeper-test checkout instead of a fetch),
# PREFLIGHT_E2E_PROOF_CMD (the script; the self-test replaces it).
echo "7) every closed bug in the milestone has an end-to-end proof (artifact-keeper-test)"
e2e_mode="${PREFLIGHT_E2E_PROOF_MODE:-advisory}"
e2e_cmd="${PREFLIGHT_E2E_PROOF_CMD:-scripts/ci/check-e2e-proof.py}"
e2e_milestone="${PREFLIGHT_E2E_MILESTONE:-${cargo_ver%%-*}}"
if is_release_branch_ref; then e2e_tests_ref_default="$AUDIT_REF"; else e2e_tests_ref_default="main"; fi
e2e_tests_ref="${PREFLIGHT_TESTS_REF:-$e2e_tests_ref_default}"
# Report one finding at the strength the mode allows.
e2e_finding() { if [[ "$e2e_mode" == "enforce" ]]; then bad "$@"; else warn "$* (advisory; PREFLIGHT_E2E_PROOF_MODE=enforce blocks)"; fi; }
if [[ "${PREFLIGHT_SKIP_E2E_PROOF:-0}" == "1" ]]; then
  note "PREFLIGHT_SKIP_E2E_PROOF=1; skipped."
elif [[ "$e2e_mode" != "advisory" && "$e2e_mode" != "enforce" ]]; then
  bad "PREFLIGHT_E2E_PROOF_MODE='$e2e_mode' is neither advisory nor enforce"
elif [[ -z "$e2e_milestone" ]]; then
  note "no Cargo.toml version to name the milestone (check 2 reported it); skipped."
elif [[ ! -f "$e2e_cmd" ]] || ! command -v python3 >/dev/null 2>&1; then
  if [[ "$e2e_mode" == "enforce" ]]; then
    echo "INFRA: ${e2e_cmd} or python3 is missing; check 7 cannot list the milestone's bugs" >&2
    infra_exit
  fi
  warn "${e2e_cmd} or python3 is missing; check 7 not measured (advisory)"
else
  e2e_args=(milestone --milestone "$e2e_milestone" --repo "$REPO")
  if [[ -n "${PREFLIGHT_TESTS_DIR:-}" ]]; then
    e2e_args+=(--tests-dir "$PREFLIGHT_TESTS_DIR" --tests-ref "$e2e_tests_ref")
  else
    e2e_args+=(--tests-ref "$e2e_tests_ref")
  fi
  note "milestone ${e2e_milestone}, tests at artifact-keeper-test@${e2e_tests_ref}, mode ${e2e_mode}"
  e2e_rc=0
  e2e_out="$(python3 "$e2e_cmd" "${e2e_args[@]}" 2>&1)" || e2e_rc=$?
  case "$e2e_rc" in
    0)
      ok "every closed bug in ${e2e_milestone} has an end-to-end proof or an exemption"
      ;;
    1)
      e2e_finding "closed bugs in ${e2e_milestone} without an end-to-end proof in the gate:"
      printf '%s\n' "$e2e_out" | grep -E '^  #[0-9]+ +(MISSING|DEFERRED|UNWIRED) ' | head -200 | cut -c1-150 | sed 's/^/  /' || true
      printf '%s\n' "$e2e_out" | grep -E '^  totals:' | sed 's/^/  /' || true
      note "  -> add a tier (COVERS=\"N\", a FIX #N case, wired into release-gate.yml), or a reviewed"
      note "     row in scripts/ci/e2e-exemptions.tsv. CONTRIBUTING.md has the rules."
      ;;
    *)
      if [[ "$e2e_mode" == "enforce" ]]; then
        printf '%s\n' "$e2e_out" | tail -5 >&2
        echo "INFRA: check 7 could not list the milestone's bugs or read artifact-keeper-test@${e2e_tests_ref}" >&2
        infra_exit
      fi
      warn "check 7 could not be measured (advisory): $(printf '%s\n' "$e2e_out" | grep -m1 INFRA | cut -c1-120 || true)"
      ;;
  esac
fi
echo
# --- check 8: the nightly full gate's result for this commit (advisory) -----
#
# A Release Candidate used to be the first time the commit met the full gate,
# so a candidate often went red on drift and each retry cost a full 1.5-3 h
# run (#6075; 8 of 10 candidates on 2026-11-15/16). The nightly gate
# (nightly-release-gate.yml, #6073) now runs the same gate every night on
# main and each active release/X.Y.x and writes the commit status
# `release-gate/nightly` (success/failure) on the commit it tested. Cut from
# a commit it measured green.
#
# A release prep is never the commit the nightly tested: it lands after the
# fact. So a commit counts as covered when it differs from a commit the
# nightly measured only in release BOOKKEEPING: CHANGELOG.md,
# .github/release-notes/, changes/unreleased/, docker/*/VERSION (the release
# prep's path set, release-commit-exemptions.sh), and version-only line changes
# in Cargo.toml, Cargo.lock and backend/src/api/openapi.rs. The walk goes back
# along first parents while every commit is bookkeeping-only; the first
# commit with a nightly result decides. Past the first non-bookkeeping commit,
# nothing older vouches for HEAD.
#
# ADVISORY by design (#6075 asks for a warning): the nightly is advisory, a
# candidate still runs the full gate, and a fresh commit legitimately has no
# nightly result yet. Every outcome is ok or warn, never FAIL or INFRA. When
# HEAD is not covered, the newest nightly-green commit within the last
# PREFLIGHT_NIGHTLY_LOOKBACK (default 30) first-parent commits is named as
# the one to cut from.
#
# Env: PREFLIGHT_SKIP_NIGHTLY_GATE=1 skips it; PREFLIGHT_NIGHTLY_LOOKBACK.
echo "8) nightly full gate result for the commit being cut (advisory)"
NIGHTLY_CONTEXT="release-gate/nightly"

# Prints "<state> <target_url>" of the newest release-gate/nightly status on
# a commit, "none" when it has none. Non-zero exit when the API failed.
nightly_status() {
  local out
  out="$(gh api "repos/${REPO}/commits/$1/statuses?per_page=100" \
    --jq "[.[] | select(.context == \"${NIGHTLY_CONTEXT}\")][0] // empty | \"\(.state) \(.target_url)\"" 2>/dev/null)" || return 1
  printf '%s\n' "${out:-none}"
}

# True when commit $1 changes only release bookkeeping relative to its first
# parent. A root commit or an unreadable diff is not bookkeeping.
bookkeeping_only_commit() {
  local c="$1" f changed
  git rev-parse -q --verify "${c}^" >/dev/null 2>&1 || return 1
  changed="$(git diff --name-only "${c}^" "$c" 2>/dev/null)" || return 1
  while IFS= read -r f; do
    [[ -z "$f" ]] && continue
    case "$f" in
      CHANGELOG.md|.github/release-notes/*|changes/unreleased/*|docker/*/VERSION) ;;
      Cargo.toml|Cargo.lock|backend/src/api/openapi.rs)
        # Every changed line must be a version line (the X.Y.Z bump).
        if git diff -U0 "${c}^" "$c" -- "$f" | grep -E '^[+-]' | grep -vE '^(\+\+\+|---) ' \
             | grep -qvE '^[+-][[:space:]]*version[[:space:]]*[:=]'; then
          return 1
        fi ;;
      *) return 1 ;;
    esac
  done <<<"$changed"
  return 0
}

if [[ "${PREFLIGHT_SKIP_NIGHTLY_GATE:-0}" == "1" ]]; then
  note "PREFLIGHT_SKIP_NIGHTLY_GATE=1; skipped."
elif ! command -v gh >/dev/null 2>&1; then
  note "NOT MEASURED (gh not on PATH)."
else
  nightly_head="$(git rev-parse HEAD 2>/dev/null || true)"
  lookback="${PREFLIGHT_NIGHTLY_LOOKBACK:-30}"
  nightly_verdict=""; nightly_at=""; nightly_url=""; nightly_err=0
  c="$nightly_head"
  while [[ -n "$c" ]]; do
    if ! s="$(nightly_status "$c")"; then nightly_err=1; break; fi
    if [[ "$s" != none ]]; then
      nightly_verdict="${s%% *}"; nightly_url="${s#* }"; nightly_at="$c"; break
    fi
    bookkeeping_only_commit "$c" || break
    c="$(git rev-parse -q --verify "${c}^" 2>/dev/null || true)"
  done
  if [[ "$nightly_err" -eq 1 ]]; then
    warn "could not read the ${NIGHTLY_CONTEXT} status (gh api failed); check 8 not measured (advisory)"
  elif [[ "$nightly_verdict" == success ]]; then
    if [[ "$nightly_at" == "$nightly_head" ]]; then
      ok "the nightly full gate was green on this commit (${nightly_url})"
    else
      ok "the nightly full gate was green on ${nightly_at:0:7}; this commit differs from it only in release bookkeeping (${nightly_url})"
    fi
  else
    if [[ -n "$nightly_verdict" ]]; then
      warn "the nightly full gate was ${nightly_verdict^^} on ${nightly_at:0:7}$([[ "$nightly_at" != "$nightly_head" ]] && echo ', which this commit differs from only in bookkeeping') (${nightly_url})"
      note "  -> its tracking issues: label release-gate, title 'Nightly gate [...]'. A candidate on this commit will most likely go red on the same tiers."
    else
      warn "no nightly full gate result for this commit or for any commit it differs from only in release bookkeeping"
    fi
    # Name the commit to cut from instead.
    green=""
    while read -r cand; do
      [[ -z "$cand" || "$cand" == "$nightly_at" ]] && continue
      s="$(nightly_status "$cand" 2>/dev/null)" || break
      if [[ "${s%% *}" == success ]]; then green="$cand"; break; fi
    done < <(git rev-list --first-parent -n "$lookback" HEAD 2>/dev/null)
    if [[ -n "$green" ]]; then
      note "  -> the newest nightly-green commit on ${AUDIT_REF} is ${green:0:7} ($(git log -1 --format=%s "$green" | cut -c1-70))."
      note "     Cut from it: base the release prep on it, so the prep adds only bookkeeping (RELEASING.md, 'Cut from a nightly-green commit')."
    else
      note "  -> no nightly-green commit in the last ${lookback} first-parent commits of ${AUDIT_REF}. Cutting anyway means the candidate is the first full-gate run of this tree."
    fi
  fi
fi
echo
# --- verdict ----------------------------------------------------------------
#
# The ref and sha are part of the verdict, not decoration. A bare "READY" is
# ambiguous about WHAT is ready, and that ambiguity is exactly how v1.7.5,
# v1.7.6 and v1.7.7 were each cut from release/1.7.x on the strength of a
# preflight transcript that had, in fact, audited main.
if [[ "$problems" -gt 0 ]]; then
  echo "${RED}NOT READY${RST} to cut from ${AUDIT_REF}@${AUDIT_SHA}: $problems blocking problem(s). Fix them on ${AUDIT_REF} before tagging."
  exit 1
fi
echo "${GRN}READY${RST} to cut from ${AUDIT_REF}@${AUDIT_SHA}: no blocking problems."
exit 0
