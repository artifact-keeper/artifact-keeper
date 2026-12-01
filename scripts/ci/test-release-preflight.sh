#!/usr/bin/env bash
#
# Self-test for scripts/ci/release-preflight.sh checks 1, 3, 4, 5, 6, 7 and 8
# (issues #3308, #3309, #3338 and #3339).
#
# WHY THIS EXISTS
#   Check 3 measures whether main's last Docker Publish published its manifest.
#   It used to `warn` on a red result and let the script exit 0, so the tool
#   printed "a tag cut will likely stall" and "READY: ... Safe to cut the tag."
#   in the same run. That is worse than no preflight, because it launders a
#   measured red into an explicit go-ahead.
#
#   The failure is invisible to any test that only checks the happy path: with
#   a GREEN Docker Publish the buggy and the fixed script are identical. So the
#   case that must be covered is specifically the MEASURED-RED one, and the
#   test has to be able to fail. Revert the measured-red branch's `bad` back to
#   `warn` and case 2 below goes red; that is the property being asserted.
#
# HOW
#   The script reaches GitHub only through `gh`. We put a stub `gh` first on
#   PATH that replays canned job conclusions, so no network and no repo state
#   is involved. Checks 1 and 2 are neutralised (a temp repo with a matching
#   version set and no release/* branches) so the exit code isolates check 3.
#
# Usage: bash scripts/ci/test-release-preflight.sh
set -uo pipefail

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/release-preflight.sh"
[ -f "$SCRIPT" ] || { echo "cannot find release-preflight.sh next to this test" >&2; exit 2; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
fails=0

pass() { printf '  \033[32mPASS\033[0m  %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$*"; fails=$((fails + 1)); }

# --- a minimal repo that satisfies checks 1 and 2 ---------------------------
REPO_DIR="$WORK/repo"
mkdir -p "$REPO_DIR/scripts/ci" "$REPO_DIR/backend/src/api"
cp "$SCRIPT" "$REPO_DIR/scripts/ci/release-preflight.sh"
# Check 5 sources its exemption set from beside the script (#3829), so the
# fixture repos need it too -- the real file, never a copy of the rules.
cp "$(dirname "$SCRIPT")/release-commit-exemptions.sh" "$REPO_DIR/scripts/ci/"
printf 'version = "9.9.9"\n' > "$REPO_DIR/Cargo.toml"
printf 'version = "9.9.9"\n' > "$REPO_DIR/backend/src/api/openapi.rs"
printf 'name = "artifact-keeper-backend"\nversion = "9.9.9"\n' > "$REPO_DIR/Cargo.lock"
# No .trivyignore => check 1 warns and skips, which is not blocking.
git -C "$REPO_DIR" init -q
git -C "$REPO_DIR" remote add origin https://github.com/artifact-keeper/artifact-keeper.git
git -C "$REPO_DIR" -c user.email=t@t -c user.name=t add -A
git -C "$REPO_DIR" -c user.email=t@t -c user.name=t commit -qm init

# `git ls-remote --heads origin 'release/*'` must succeed; it returns
# $FAKE_RELEASE_REFS (ls-remote wire format) so the check-1 cases can
# simulate active release branches, and nothing by default.
STUB="$WORK/bin"; mkdir -p "$STUB"
cat > "$STUB/git" <<'STUBGIT'
#!/usr/bin/env bash
for a in "$@"; do
  if [ "$a" = "ls-remote" ]; then
    [ -n "${FAKE_RELEASE_REFS-}" ] && printf '%s\n' "$FAKE_RELEASE_REFS"
    exit 0
  fi
done
exec /usr/bin/git "$@"
STUBGIT
chmod +x "$STUB/git"

# --- gh stub ----------------------------------------------------------------
# Replays:
#   * the head_sha-scoped Docker Publish run query (#3338):
#       FAKE_API_FAIL=1     -> the query itself fails       (INFRA path)
#       FAKE_RUN_ID=""      -> no run exists for the commit (not-built path)
#       FAKE_RUN_STATUS     -> run status (default completed)
#   * job conclusions via $FAKE_SECURITY_SCAN / $FAKE_MANIFEST, and the
#     -scanner variant's manifest job via $FAKE_SCANNER_MANIFEST (absent when
#     unset, like a run from before #5971)
#   * a release branch's .trivyignore via $FAKE_REL_TRIVYIGNORE (#3309); the
#     real call pipes `--jq .content` through `base64 -d`, so the stub emits
#     the base64 of the fixture text.
cat > "$STUB/gh" <<'STUBGH'
#!/usr/bin/env bash
case "$1" in
  api)
    case "$2" in
      graphql)
        # Check 7's milestone query (check-e2e-proof.py), only when a check-7
        # case sets it.
        if [ -n "${FAKE_E2E_GRAPHQL-}" ]; then printf '%s\n' "$FAKE_E2E_GRAPHQL"; exit 0; fi
        # The PR -> closing-issue map for check 5. $FAKE_CLOSES_MAP is already
        # in the `<pr>:<issue>,<issue>` shape the real --jq produces.
        [ "${FAKE_GRAPHQL_FAIL-0}" = "1" ] && exit 1
        # $FAKE_ISSUE_NUMBER is an ISSUE that a range subject ends in. The
        # real API answers `pullRequest(number:N)` on it with NOT_FOUND and gh
        # exits 1, failing the whole query; `issueOrPullRequest` resolves it.
        if [ -n "${FAKE_ISSUE_NUMBER-}" ] \
           && printf '%s ' "$@" | grep -qE "[^A-Za-z]pullRequest\(number:${FAKE_ISSUE_NUMBER}\)"; then
          echo "gh: Could not resolve to a PullRequest with the number of ${FAKE_ISSUE_NUMBER}." >&2
          exit 1
        fi
        # $FAKE_GRAPHQL_RAW replays a response body verbatim, with gh's exit
        # code $FAKE_GRAPHQL_RC (default 1, as gh exits on any `errors`).
        if [ -n "${FAKE_GRAPHQL_RAW-}" ]; then
          printf '%s\n' "$FAKE_GRAPHQL_RAW"; exit "${FAKE_GRAPHQL_RC-1}"
        fi
        # Otherwise answer as the API does: a `data.repository` object keyed
        # by the query's own `pN:` aliases. A number in $FAKE_CLOSES_MAP is a
        # PR; any other number resolves to `{}` (an issue). A number in
        # $FAKE_UNRESOLVABLE_PRS (space separated) is a PR GitHub no longer
        # resolves (a deleted author, #6407): its alias is null and `errors`
        # carries a NOT_FOUND for it -- or $FAKE_GRAPHQL_ERROR_TYPE, to prove
        # that other error types still fail closed. gh then exits 1 and
        # prints the body unfiltered, which is what the real one does.
        q=""; prev=""
        for a in "$@"; do [ "$prev" = "-f" ] && q="${a#query=}"; prev="$a"; done
        pairs="$(printf '%s' "$q" | grep -oE 'p[0-9]+: issueOrPullRequest\(number:[0-9]+\)' \
                 | sed -E 's/: issueOrPullRequest\(number:/ /; s/\)$//')"
        body="$(jq -nc --arg pairs "$pairs" --arg map "${FAKE_CLOSES_MAP-}" \
                  --arg gone " ${FAKE_UNRESOLVABLE_PRS-} " --arg et "${FAKE_GRAPHQL_ERROR_TYPE:-NOT_FOUND}" '
          ($map | split("\n") | map(select(length > 0) | split(":")
                | {key: .[0], value: (.[1] // "" | split(",") | map(select(length > 0) | tonumber))})
                | from_entries) as $m
          | ($pairs | split("\n") | map(select(length > 0) | split(" "))) as $ps
          | {data: {repository: ($ps | map(.[0] as $a | .[1] as $n
                | {key: $a, value: (if ($gone | contains(" " + $n + " ")) then null
                                    elif $m[$n] then {number: ($n | tonumber),
                                         closingIssuesReferences: {nodes: ($m[$n] | map({number: .}))}}
                                    else {} end)}) | from_entries)},
             errors: [$ps[] | .[0] as $a | .[1] as $n | select($gone | contains(" " + $n + " "))
                      | {type: $et, path: ["repository", $a],
                         message: "Could not resolve to an issue or pull request with the number of \($n)."}]}
          | if (.errors | length) == 0 then del(.errors) else . end')"
        printf '%s\n' "$body"
        printf '%s' "$body" | grep -q '"errors"' && exit 1
        exit 0
        ;;
      *milestones*)
        [ -n "${FAKE_E2E_MILESTONES-}" ] && printf '%s\n' "$FAKE_E2E_MILESTONES"
        exit 0
        ;;
      *actions/workflows/docker-publish.yml/runs*)
        [ "${FAKE_API_FAIL-0}" = "1" ] && exit 1
        # Answers as the API does (a workflow_runs JSON document) and applies
        # the caller's REAL --jq, so the script's filters are exercised.
        # $FAKE_RUNS, one "<id> <status> <event> [<branch>]" per line, newest
        # first, replays several runs for one sha (a PROMOTE dispatch sharing
        # HEAD's sha, #6168). Otherwise one push run. <branch> defaults to
        # the audited branch.
        jqx=""; prev=""
        for a in "$@"; do [ "$prev" = "--jq" ] && jqx="$a"; prev="$a"; done
        br="${PREFLIGHT_REF:-$(git rev-parse --abbrev-ref HEAD 2>/dev/null)}"; br="${br#refs/heads/}"
        lines="${FAKE_RUNS-}"
        if [ -z "${FAKE_RUNS+x}" ] || [ -z "$lines" ]; then
          run_id="${FAKE_RUN_ID-12345}"
          lines=""; [ -n "$run_id" ] && lines="$run_id ${FAKE_RUN_STATUS-completed} push"
        fi
        printf '%s\n' "$lines" | awk -v b="$br" 'NF { printf "%s\t%s\t%s\t%s\n", $1, $2, $3, (NF >= 4 ? $4 : b) }' \
          | jq -R -s 'split("\n") | map(select(length > 0) | split("\t")
                      | {id: (.[0] | tonumber), status: .[1], event: .[2], head_branch: .[3]})
                      | {workflow_runs: .}' \
          | jq --argjson n "$(sed -n 's/.*[?&]per_page=\([0-9]*\).*/\1/p' <<< "$2" | grep . || echo 30)" \
               '.workflow_runs |= .[:$n]' \
          | jq -r "$jqx"
        exit 0
        ;;
      *commits/*/statuses*)
        # Check 8's release-gate/nightly lookup. FAKE_NIGHTLY_<sha> is the
        # "<state> <url>" the real --jq prints; unset means no status.
        [ "${FAKE_NIGHTLY_FAIL-0}" = "1" ] && exit 1
        sha="${2#*commits/}"; sha="${sha%%/*}"; v="FAKE_NIGHTLY_${sha}"
        [ -n "${!v-}" ] && printf '%s\n' "${!v}"
        exit 0
        ;;
      *contents/.trivyignore*)
        if [ -n "${FAKE_REL_TRIVYIGNORE-}" ]; then
          printf '%s\n' "$FAKE_REL_TRIVYIGNORE" | base64
          exit 0
        fi
        exit 1
        ;;
    esac
    ;;
  run)
    case "$2" in
      view)
        # Builds the run's jobs document and applies the caller's REAL --jq.
        # Per-run FAKE_SECURITY_SCAN_<id> / FAKE_MANIFEST_<id> fall back to
        # the global answers; FAKE_FAILED_JOB_<id> adds a failed build job.
        jqx=""; prev=""
        for a in "$@"; do [ "$prev" = "--jq" ] && jqx="$a"; prev="$a"; done
        # FAKE_FAILED_CONCLUSION_<id> (default failure) is that job's
        # conclusion; FAKE_NO_JOBS_<id>=1 lists no jobs (a run cancelled
        # before starting); FAKE_VIEW_FAIL_<id>=1 makes the call fail.
        sv="FAKE_SECURITY_SCAN_$3"; mv="FAKE_MANIFEST_$3"; fv="FAKE_FAILED_JOB_$3"
        cv="FAKE_FAILED_CONCLUSION_$3"; nv="FAKE_NO_JOBS_$3"; xv="FAKE_VIEW_FAIL_$3"
        ov="FAKE_NO_SCAN_JOB_$3"  # =1: the run lists jobs but no Security Scan
        [ "${!xv-0}" = "1" ] && exit 1
        # FAKE_JOBS_JSON_<id>: the run's whole jobs document, verbatim (an
        # in-flight run's jobs carry status as well as conclusion, #6166).
        jv="FAKE_JOBS_JSON_$3"
        if [ -n "${!jv-}" ]; then printf '%s\n' "${!jv}" | jq -r "$jqx"; exit 0; fi
        if [ "${!nv-0}" = "1" ]; then echo '{"jobs":[]}' | jq -r "$jqx"; exit 0; fi
        if [ "${!ov-0}" = "1" ]; then
          echo '{"jobs":[{"name":"Resolve inputs","conclusion":"success"}]}' | jq -r "$jqx"; exit 0
        fi
        # The image build job: FAKE_FAILED_JOB_<id> names a failed one;
        # otherwise a PROMOTE shape (Security Scan skipped) skips it under
        # its unexpanded matrix name, and anything else built it.
        # FAKE_EXTRA_FAILED_<id> adds a failed non-build job (e.g. a re-tag).
        ev="FAKE_EXTRA_FAILED_$3"
        jq -nc --arg s "${!sv-${FAKE_SECURITY_SCAN-success}}" --arg m "${!mv-${FAKE_MANIFEST-success}}" \
               --arg f "${!fv-}" --arg fc "${!cv-failure}" --arg e "${!ev-}" \
               --arg sm "${FAKE_SCANNER_MANIFEST-}" \
          '{jobs: ([{name: "Security Scan", conclusion: $s},
                    {name: "Backend Multi-Arch Manifest", conclusion: $m}]
                   + (if $sm == "" then [] else [{name: "Backend Scanner Variant Multi-Arch Manifest", conclusion: $sm}] end)
                   + (if $f != "" then [{name: $f, conclusion: $fc}]
                      elif $s == "skipped" then [{name: "Backend (${{ matrix.platform }})", conclusion: "skipped"}]
                      else [{name: "Backend (linux/amd64)", conclusion: "success"}] end)
                   + (if $e == "" then [] else [{name: $e, conclusion: "failure"}] end))}' \
          | jq -r "$jqx"
        ;;
    esac
    ;;
esac
exit 0
STUBGH
chmod +x "$STUB/gh"

run_case() {
  # Check 4 is exercised by its own fixture below; skip it here so these exit
  # codes stay a statement about check 3 alone.
  ( cd "$REPO_DIR" && PATH="$STUB:$PATH" \
      PREFLIGHT_REPO=artifact-keeper/artifact-keeper \
      PREFLIGHT_SKIP_VERSION_PIN=1 \
      PREFLIGHT_SKIP_CHANGELOG_RECON=1 \
      bash scripts/ci/release-preflight.sh >"$WORK/out.txt" 2>&1 )
  echo $?
}

expect() { # <label> <expected-exit> <expected-substring>
  local label="$1" want="$2" needle="$3" got
  got="$(run_case)"
  if [ "$got" != "$want" ]; then
    fail "$label: expected exit $want, got $got"
    sed 's/^/        /' "$WORK/out.txt" >&2
  elif ! grep -qF "$needle" "$WORK/out.txt"; then
    fail "$label: exit $got correct but output lacks '$needle'"
    sed 's/^/        /' "$WORK/out.txt" >&2
  else
    pass "$label (exit $got)"
  fi
}

echo "release-preflight check 3 (#3308, #3338)"

# 1. Green publish stays READY. Guards against over-correcting into a gate
#    that blocks every cut.
FAKE_SECURITY_SCAN=success FAKE_MANIFEST=success \
  expect "green Docker Publish -> READY" 0 "READY"

# 2. THE REGRESSION. A measured red must block. Reverting `bad` to `warn` on
#    the measured-red branch of check 3 turns this red.
FAKE_SECURITY_SCAN=failure FAKE_MANIFEST=skipped \
  expect "red Docker Publish -> NOT READY" 1 "NOT READY"

# 3. Security Scan green but the manifest did not publish is still red: the
#    manifest is the thing the release chain consumes.
FAKE_SECURITY_SCAN=success FAKE_MANIFEST=skipped \
  expect "manifest skipped -> NOT READY" 1 "NOT READY"

# 3b. The -scanner variant's manifest counts like the backend's (#5971).
FAKE_SECURITY_SCAN=success FAKE_MANIFEST=success FAKE_SCANNER_MANIFEST=success \
  expect "both backend manifests green -> READY" 0 "READY"
FAKE_SECURITY_SCAN=success FAKE_MANIFEST=success FAKE_SCANNER_MANIFEST=failure \
  expect "-scanner manifest red -> NOT READY" 1 "Backend Multi-Arch Manifest=failure"

# 4. Could not measure is NOT a readiness verdict -- it is INFRA (exit 2).
#    Distinct from both "green" and "red"; retryable.
FAKE_API_FAIL=1 FAKE_SECURITY_SCAN=success FAKE_MANIFEST=success \
  expect "unqueryable runs -> INFRA" 2 "INFRA"

# 4b. THE #3338 DISTINCTION: the query succeeded and there is NO run for this
#     commit. That is "not built yet" -- a fourth outcome. It must NOT read
#     as INFRA (nothing to retry), and it must NOT read as a pass (the images
#     the tag would pin do not exist).
FAKE_RUN_ID="" FAKE_SECURITY_SCAN=success FAKE_MANIFEST=success \
  expect "no run for this commit -> NOT READY (not built)" 1 "NOT been built"

# 4c. A run that exists but has not finished has no verdict yet. Blocking:
#     treating in-flight as absent or as green would launder an unfinished
#     measurement (#3338).
FAKE_RUN_STATUS=in_progress FAKE_SECURITY_SCAN=success FAKE_MANIFEST=success \
  expect "run still in progress -> NOT READY (wait)" 1 "still 'in_progress'"

# 4d. THE 1.11.14 PROMOTE REGRESSION (#6168: run 44116256357 over push run
#     44080746556 on e808fdac). release-promote.yml dispatches a PROMOTE on
#     main; its head_sha is HEAD's. It skips Security Scan, fails no job, and
#     its re-tag manifest job is green. Taking "the newest run for the sha"
#     read it as HEAD's build and refused every cut. The push run is the build.
FAKE_RUNS=$'900 completed workflow_dispatch\n800 completed push' \
FAKE_SECURITY_SCAN_900=skipped FAKE_MANIFEST_900=success \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "newer PROMOTE dispatch on HEAD's sha -> push run decides, READY" 0 "run 800 (push) is the newest build"

# 4e. ...and a RED push run still decides beside a green PROMOTE: a re-tag
#     must not launder a failed build.
FAKE_RUNS=$'900 completed workflow_dispatch\n800 completed push' \
FAKE_SECURITY_SCAN_900=skipped FAKE_MANIFEST_900=success \
FAKE_SECURITY_SCAN_800=failure FAKE_MANIFEST_800=skipped \
  expect "red push run beside a green PROMOTE -> NOT READY" 1 "did NOT cleanly publish"

# 4f. No push run (a docs-only tip, #3629) and only a PROMOTE: nothing built
#     HEAD. Not a pass.
FAKE_RUNS='900 completed workflow_dispatch' \
FAKE_SECURITY_SCAN_900=skipped FAKE_MANIFEST_900=success \
  expect "only a PROMOTE dispatch for HEAD -> NOT READY (not built)" 1 "NOT been built"

# 4g. No push run, a hand-dispatched BUILD older than a PROMOTE: the build
#     decides (the documented "trigger Docker Publish on this commit" path).
FAKE_RUNS=$'901 completed workflow_dispatch\n700 completed workflow_dispatch' \
FAKE_SECURITY_SCAN_901=skipped FAKE_MANIFEST_901=success \
FAKE_SECURITY_SCAN_700=success FAKE_MANIFEST_700=success \
  expect "hand-dispatched build under a PROMOTE -> READY" 0 "run 901 (workflow_dispatch) built nothing"

# 4h. A FAILED hand-dispatched build also has Security Scan skipped (its build
#     job failed first). It is a build, not a promote: it stays the verdict,
#     and must not read as "not built" or fall through to an older run.
FAKE_RUNS=$'902 completed workflow_dispatch\n700 completed workflow_dispatch' \
FAKE_SECURITY_SCAN_902=skipped FAKE_MANIFEST_902=skipped FAKE_FAILED_JOB_902="Backend (linux/amd64)" \
FAKE_SECURITY_SCAN_700=success FAKE_MANIFEST_700=success \
  expect "failed hand-dispatched build (scan skipped) -> its red decides" 1 "run 902: Security Scan=skipped"

# 4i. A red push run, then a NEWER green build dispatched on the same branch:
#     someone rebuilt the commit; the green rebuild decides.
FAKE_RUNS=$'903 completed workflow_dispatch\n800 completed push' \
FAKE_SECURITY_SCAN_903=success FAKE_MANIFEST_903=success \
FAKE_SECURITY_SCAN_800=failure FAKE_MANIFEST_800=skipped \
  expect "red push run, newer green rebuild -> READY" 0 "run 903 (workflow_dispatch) is the newest build"

# 4j. The same sha pushed to ANOTHER branch is not this ref's build, and a
#     scheduled run never counts (the real --jq filter drops it).
FAKE_RUNS=$'905 completed schedule\n904 completed push release/1.11.x' \
FAKE_SECURITY_SCAN_904=success FAKE_MANIFEST_904=success \
FAKE_SECURITY_SCAN_905=success FAKE_MANIFEST_905=success \
  expect "only another branch's push and a schedule run -> NOT READY (not built)" 1 "NOT been built"

# 4k. ...while a green build of the sha on another branch does not mask a
#     red one on this branch.
FAKE_RUNS=$'904 completed push release/1.11.x\n800 completed push' \
FAKE_SECURITY_SCAN_904=success FAKE_MANIFEST_904=success \
FAKE_SECURITY_SCAN_800=failure FAKE_MANIFEST_800=skipped \
  expect "green push on another branch, red here -> NOT READY" 1 "run 800: Security Scan=failure"

# 4l. THE RELEASE CANDIDATE PATH: release-candidate.yml dispatches preflight
#     with ref=<sha>, so PREFLIGHT_REF names no branch. The branch is the one
#     the sha's push run is on; a review of #6167 caught a version that
#     filtered on the sha and reported every candidate "not built".
PREFLIGHT_REF=0123456789abcdef0123456789abcdef01234567 \
FAKE_RUNS=$'900 completed workflow_dispatch main\n800 completed push main' \
FAKE_SECURITY_SCAN_900=skipped FAKE_MANIFEST_900=success \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "candidate path: sha ref, push run on main -> READY" 0 "the sha's runs are on main"

# 4m. ...and with push runs on SEVERAL branches and no branch named, every
#     branch's newest build must be green: a green release/* build must not
#     vouch for a red main.
PREFLIGHT_REF=HEAD \
FAKE_RUNS=$'904 completed push release/1.11.x\n800 completed push main' \
FAKE_SECURITY_SCAN_904=success FAKE_MANIFEST_904=success \
FAKE_SECURITY_SCAN_800=failure FAKE_MANIFEST_800=skipped \
  expect "no branch named, push runs on two branches, one red -> NOT READY" 1 "run 800: Security Scan=failure"

# 4n. PREFLIGHT_BRANCH resolves it.
PREFLIGHT_REF=HEAD PREFLIGHT_BRANCH=main \
FAKE_RUNS=$'904 completed push release/1.11.x\n800 completed push main' \
FAKE_SECURITY_SCAN_904=success FAKE_MANIFEST_904=success \
FAKE_SECURITY_SCAN_800=failure FAKE_MANIFEST_800=skipped \
  expect "PREFLIGHT_BRANCH names the branch -> its red decides" 1 "run 800: Security Scan=failure"

# 4o. A NEWER red rebuild over a green push run: the newest build decides,
#     in either direction.
FAKE_RUNS=$'906 completed workflow_dispatch\n800 completed push' \
FAKE_SECURITY_SCAN_906=failure FAKE_MANIFEST_906=skipped \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "newer red rebuild over a green push run -> NOT READY" 1 "run 906: Security Scan=failure"

# 4p. An OLDER green dispatch under a red push run does not rescue it.
FAKE_RUNS=$'800 completed push\n700 completed workflow_dispatch' \
FAKE_SECURITY_SCAN_800=failure FAKE_MANIFEST_800=skipped \
FAKE_SECURITY_SCAN_700=success FAKE_MANIFEST_700=success \
  expect "older green dispatch under a red push run -> NOT READY" 1 "run 800: Security Scan=failure"

# 4q. A dispatch cancelled before any job (it lists no jobs) built nothing;
#     it must not block the sha with INFRA forever.
FAKE_RUNS=$'907 completed workflow_dispatch\n800 completed push' \
FAKE_NO_JOBS_907=1 \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "jobless cancelled dispatch over a green push run -> READY" 0 "run 907 (workflow_dispatch) built nothing"

# 4q2. A PUSH run replaced while pending (main pushes coalesce, #6242) lists
#      no jobs: NOT READY with the re-run instruction, not INFRA.
FAKE_RUNS=$'801 completed push' \
FAKE_NO_JOBS_801=1 \
  expect "push run replaced before any job -> NOT READY, re-run it" 1 "gh run rerun 801"

# 4q3. ...and once re-run green (same run id, new attempt), READY again.
FAKE_RUNS=$'801 completed push' \
FAKE_SECURITY_SCAN_801=success FAKE_MANIFEST_801=success \
  expect "replaced push run, re-run green -> READY" 0 "this commit's images published cleanly"

# 4r. A newer dispatch whose jobs cannot be read is INFRA, not a skip.
FAKE_RUNS=$'908 completed workflow_dispatch\n800 completed push' \
FAKE_VIEW_FAIL_908=1 \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "unreadable newer dispatch -> INFRA" 2 "could not read job conclusions from run 908"

# 4s. A build job CANCELLED (or timed out) also skips Security Scan; that run
#     built, and its result decides.
FAKE_RUNS=$'909 completed workflow_dispatch\n800 completed push' \
FAKE_SECURITY_SCAN_909=skipped FAKE_MANIFEST_909=skipped \
FAKE_FAILED_JOB_909="Backend (linux/amd64)" FAKE_FAILED_CONCLUSION_909=cancelled \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "newer rebuild with a cancelled build job -> NOT READY" 1 "run 909: Security Scan=skipped"

# 4t. A run still in flight above a completed build blocks (no verdict yet)
#     while it may still build; one that has skipped every build is 4ab.
FAKE_RUNS=$'910 in_progress workflow_dispatch\n800 completed push' \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "in-flight dispatch above a green push run -> NOT READY (wait)" 1 "still 'in_progress'"

# 4u. A dispatch that lists jobs but NO Security Scan job cannot be
#     classified: INFRA, never skipped as "built nothing" (that would let an
#     older run decide).
FAKE_RUNS=$'911 completed workflow_dispatch\n700 completed workflow_dispatch' \
FAKE_NO_SCAN_JOB_911=1 \
FAKE_SECURITY_SCAN_700=success FAKE_MANIFEST_700=success \
  expect "dispatch with no Security Scan job -> INFRA" 2 "could not read job conclusions from run 911"

# 4v. A build job that TIMED OUT, like a failed or cancelled one, means the
#     run built.
FAKE_RUNS=$'912 completed workflow_dispatch\n800 completed push' \
FAKE_SECURITY_SCAN_912=skipped FAKE_MANIFEST_912=skipped \
FAKE_FAILED_JOB_912="Backend (linux/amd64)" FAKE_FAILED_CONCLUSION_912=timed_out \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "newer rebuild with a timed-out build job -> NOT READY" 1 "run 912: Security Scan=skipped"

# 4w. A tag ref audits the tag's own runs (head_branch is the tag name).
PREFLIGHT_REF=refs/tags/v9.9.9 \
FAKE_RUNS=$'913 completed push v9.9.9\n800 completed push main' \
FAKE_SECURITY_SCAN_913=success FAKE_MANIFEST_913=success \
FAKE_SECURITY_SCAN_800=failure FAKE_MANIFEST_800=skipped \
  expect "tag ref: the tag's run decides, main's red does not" 0 "run 913 (push) is the newest build of this sha on v9.9.9"

# 4x. No branch named and dispatch-only runs on two branches: the same
#     every-branch rule.
PREFLIGHT_REF=HEAD \
FAKE_RUNS=$'914 completed workflow_dispatch release/1.11.x\n915 completed workflow_dispatch main' \
FAKE_SECURITY_SCAN_914=success FAKE_MANIFEST_914=success \
FAKE_SECURITY_SCAN_915=failure FAKE_MANIFEST_915=skipped \
  expect "no branch named, dispatches on two branches, one red -> NOT READY" 1 "run 915: Security Scan=failure"

# 4y. Order is by run id, not by the API's answer order.
FAKE_RUNS=$'800 completed push\n916 completed workflow_dispatch' \
FAKE_SECURITY_SCAN_916=failure FAKE_MANIFEST_916=skipped \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "answer listed oldest first -> the newer red rebuild still decides" 1 "run 916: Security Scan=failure"

# 4z. Right after a release line is cut from this commit, its push runs on
#     both branches are green: READY, not a dead end.
PREFLIGHT_REF=0123456789abcdef0123456789abcdef01234567 \
FAKE_RUNS=$'917 completed push release/1.12.x\n800 completed push main' \
FAKE_SECURITY_SCAN_917=success FAKE_MANIFEST_917=success \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "sha built green on two branches -> READY" 0 "every branch's newest build must be green"

# 4aa. A PROMOTE that FAILS in a re-tag job still built nothing: the green
#      push run decides (the #6168 class, from a review of #6167).
FAKE_RUNS=$'918 completed workflow_dispatch\n800 completed push' \
FAKE_SECURITY_SCAN_918=skipped FAKE_MANIFEST_918=success FAKE_EXTRA_FAILED_918="Apply Floating Tags" \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "failed PROMOTE over a green push run -> READY" 0 "run 918 (workflow_dispatch) built nothing"

# 4ab. THE #6166 RACE (candidate 44116177519, preflight 44116420573 at
#      15:37:15Z). The floating-tag dispatch 44116256357 on e808fdac was
#      still in_progress: publish-preflight done, every image build job and
#      Security Scan skipped at 15:36:58, the re-tag manifest jobs running.
#      It can build nothing, so it must not hide the green push run 44080746556
#      ("still 'in_progress'" refused the candidate).
# shellcheck disable=SC2016 # a literal matrix job name, not an expansion
J_PROMOTE_INFLIGHT='{"jobs":[
  {"name":"Publish identity preflight","status":"completed","conclusion":"success"},
  {"name":"Backend (${{ matrix.platform }})","status":"completed","conclusion":"skipped"},
  {"name":"OpenSCAP (${{ matrix.platform }})","status":"completed","conclusion":"skipped"},
  {"name":"Scanner Adapter (${{ matrix.platform }})","status":"completed","conclusion":"skipped"},
  {"name":"Backend Alpine (${{ matrix.platform }})","status":"completed","conclusion":"skipped"},
  {"name":"Security Scan","status":"completed","conclusion":"skipped"},
  {"name":"Backend Multi-Arch Manifest","status":"in_progress","conclusion":""},
  {"name":"OpenSCAP Multi-Arch Manifest","status":"in_progress","conclusion":""}]}'
FAKE_RUNS=$'920 in_progress workflow_dispatch\n800 completed push' \
FAKE_JOBS_JSON_920="$J_PROMOTE_INFLIGHT" \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "in-flight floating-tag dispatch over a green push run -> READY (#6166)" 0 "run 920 (workflow_dispatch, in_progress) has skipped every image build"

# 4ac. ...and over a RED push run, the red still decides.
FAKE_RUNS=$'920 in_progress workflow_dispatch\n800 completed push' \
FAKE_JOBS_JSON_920="$J_PROMOTE_INFLIGHT" \
FAKE_SECURITY_SCAN_800=failure FAKE_MANIFEST_800=skipped \
  expect "in-flight floating-tag dispatch over a red push run -> NOT READY" 1 "did NOT cleanly publish"

# 4ad. A dispatch whose publish-preflight is still running lists no build
#      job yet: it may still build, so it blocks as before.
FAKE_RUNS=$'921 in_progress workflow_dispatch\n800 completed push' \
FAKE_JOBS_JSON_921='{"jobs":[{"name":"Publish identity preflight","status":"in_progress","conclusion":""}]}' \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "in-flight dispatch, build jobs not listed yet -> NOT READY (wait)" 1 "still 'in_progress' (run 921)"

# 4ae. An in-flight dispatch that IS building (a hand-dispatched rebuild):
#      its verdict is coming, so it blocks.
FAKE_RUNS=$'922 in_progress workflow_dispatch\n800 completed push' \
FAKE_JOBS_JSON_922='{"jobs":[
  {"name":"Publish identity preflight","status":"completed","conclusion":"success"},
  {"name":"Backend (linux/arm64)","status":"completed","conclusion":"success"},
  {"name":"Backend (linux/amd64)","status":"queued","conclusion":""}]}' \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "in-flight dispatch with a build job queued -> NOT READY (wait)" 1 "still 'in_progress' (run 922)"

# 4af. Its jobs cannot be read: no guess, it blocks (not INFRA, as before).
FAKE_RUNS=$'923 in_progress workflow_dispatch\n800 completed push' \
FAKE_VIEW_FAIL_923=1 \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "in-flight dispatch, jobs unreadable -> NOT READY (wait)" 1 "still 'in_progress' (run 923)"

# 4ag. A PUSH run in flight is this commit's build whatever its jobs show.
FAKE_RUNS=$'924 in_progress push\n800 completed push' \
FAKE_JOBS_JSON_924="$J_PROMOTE_INFLIGHT" \
FAKE_SECURITY_SCAN_800=success FAKE_MANIFEST_800=success \
  expect "in-flight push run -> NOT READY (wait), never passed over" 1 "still 'in_progress' (run 924)"

# 4ah. Only an in-flight floating-tag dispatch and no build: not built.
FAKE_RUNS='920 in_progress workflow_dispatch' \
FAKE_JOBS_JSON_920="$J_PROMOTE_INFLIGHT" \
  expect "only an in-flight floating-tag dispatch -> NOT READY (not built)" 1 "NOT been built"

# 5. The explicit human override reports the red but does not block. Separate
#    from PREFLIGHT_SKIP_DOCKER_HEALTH on purpose: "I looked, it is red,
#    proceeding" and "I did not look" must read differently.
( cd "$REPO_DIR" && PATH="$STUB:$PATH" PREFLIGHT_REPO=x/y \
    FAKE_SECURITY_SCAN=failure FAKE_MANIFEST=skipped PREFLIGHT_ALLOW_RED_PUBLISH=1 \
    PREFLIGHT_SKIP_VERSION_PIN=1 \
    PREFLIGHT_SKIP_CHANGELOG_RECON=1 \
    bash scripts/ci/release-preflight.sh >"$WORK/out.txt" 2>&1 )
rc=$?
if [ "$rc" -eq 0 ] && grep -qF "PREFLIGHT_ALLOW_RED_PUBLISH=1 was set" "$WORK/out.txt"; then
  pass "explicit override -> READY, and says so (exit 0)"
else
  fail "explicit override: expected exit 0 with the override noted, got $rc"
  sed 's/^/        /' "$WORK/out.txt" >&2
fi

echo
echo "release-preflight check 1 (#3309)"

# --- check 1 fixtures -------------------------------------------------------
#   Check 1 used to demand that main's suppression token set be a strict
#   SUPERSET of every release branch's, which made every token permanent: a
#   suppression provably dead for main's images could not be deleted while
#   any release branch still listed it (#3309, the nine stuck tokens). The
#   fix accepts an explicit `# RETIRED: <token>` tombstone as accounting for
#   a release-branch token. Both directions must hold: a tombstone permits a
#   deliberate removal (case 2), and its existence must NOT swallow a real
#   forward-port miss (case 1) -- delete the `retired_tokens` handling from
#   check 1 and case 2 goes red; make it too broad and case 1 does.
REL_REFS=$'0000000000000000000000000000000000000000\trefs/heads/release/1.6.x'

expect1() { # <label> <expected-exit> <expected-substring> <main-trivyignore> <release-trivyignore>
  local label="$1" want="$2" needle="$3" main_ti="$4" rel_ti="$5" got
  printf '%s\n' "$main_ti" > "$REPO_DIR/.trivyignore"
  ( cd "$REPO_DIR" && PATH="$STUB:$PATH" \
      PREFLIGHT_REPO=artifact-keeper/artifact-keeper \
      FAKE_RELEASE_REFS="$REL_REFS" \
      FAKE_REL_TRIVYIGNORE="$rel_ti" \
      PREFLIGHT_SKIP_VERSION_PIN=1 \
      PREFLIGHT_SKIP_CHANGELOG_RECON=1 \
      bash scripts/ci/release-preflight.sh >"$WORK/out.txt" 2>&1 )
  got=$?
  rm -f "$REPO_DIR/.trivyignore"
  if [ "$got" != "$want" ]; then
    fail "$label: expected exit $want, got $got"
    sed 's/^/        /' "$WORK/out.txt" >&2
  elif ! grep -qF "$needle" "$WORK/out.txt"; then
    fail "$label: exit $got correct but output lacks '$needle'"
    sed 's/^/        /' "$WORK/out.txt" >&2
  else
    pass "$label (exit $got)"
  fi
}

# 1. THE #3039 CASE STILL HARD-FAILS: a suppression on release/* that main
#    neither carries nor tombstones is a forward-port miss.
expect1 "release token unaccounted on main -> NOT READY" 1 "main is MISSING suppressions" \
  "CVE-2099-0001" \
  "CVE-2099-0001
CVE-2099-0002"

# 2. THE #3309 FIX: a token main deliberately removed is accounted for by a
#    machine-read tombstone, so removal is possible without disabling the
#    gate -- and the transcript says the coverage came from a tombstone.
expect1 "release token tombstoned on main -> READY" 0 "via RETIRED tombstones" \
  "CVE-2099-0001
# RETIRED: CVE-2099-0002 (2026-08-14, measured absent from main's images, #3309)" \
  "CVE-2099-0001
CVE-2099-0002"

# 3. Live coverage still passes untouched (the pre-#3309 happy path).
expect1 "release tokens all live on main -> READY" 0 "READY" \
  "CVE-2099-0001
CVE-2099-0002" \
  "CVE-2099-0001
CVE-2099-0002"

# 4. A token listed BOTH live and retired is a contradiction, not a choice
#    the gate silently makes for you.
expect1 "token both live and tombstoned -> NOT READY" 1 "BOTH as live suppressions" \
  "CVE-2099-0001
# RETIRED: CVE-2099-0001" \
  "CVE-2099-0001"

echo
echo "release-preflight ref-awareness"

# --- ref-awareness fixtures -------------------------------------------------
#   release-preflight.yml hardcoded `ref: main` in its checkout, so a preflight
#   DISPATCHED on release/1.7.x ran that branch's workflow against MAIN's tree.
#   v1.7.5, v1.7.6 and v1.7.7 were each cut on a READY verdict that was a
#   statement about a different branch. Two properties fix that and both are
#   asserted here, because both are invisible from the happy path:
#
#     * the verdict NAMES the ref and sha it evaluated, so a transcript cannot
#       be mistaken for one about another branch;
#     * check 1 -- "does MAIN account for every release/* suppression?" -- is
#       skipped when the audited ref is itself a release branch, because
#       another branch's suppressions are not a claim about this cut and the
#       branch comparing against itself is vacuous.
#
#   The second must stay NARROW in both directions: skipping it for main (or
#   for a detached HEAD, which is what a sha checkout gives) would silently
#   delete the #3039 gate, so case 3 below re-runs the exact forward-port miss
#   from check-1 case 1 with PREFLIGHT_REF=main and demands it still fails.
#
#   These cases are SCOPED to check 1, the same way every other helper in this
#   file is scoped to the check it is about (checks 3 and 4 are neutralised
#   here; check 5's own cases at the bottom neutralise 3 and 4 symmetrically).
#   That is deliberate and it should stay that way: the alternative -- giving
#   this fixture a CHANGELOG.md, a reachable stable tag and a gh stub that
#   answers check 5's GraphQL PR->issue query -- would make a check-1 assertion
#   fail whenever check 5's fixture requirements change, which is the coupling
#   that made these two changes collide in the first place. A case should be a
#   statement about one check.
expectref() { # <label> <expected-exit> <expected-substring> <preflight-ref> [main-trivyignore] [rel-trivyignore]
  local label="$1" want="$2" needle="$3" pref="$4" main_ti="${5:-}" rel_ti="${6:-}" got
  [ -n "$main_ti" ] && printf '%s\n' "$main_ti" > "$REPO_DIR/.trivyignore"
  ( cd "$REPO_DIR" && PATH="$STUB:$PATH" \
      PREFLIGHT_REPO=artifact-keeper/artifact-keeper \
      PREFLIGHT_REF="$pref" \
      FAKE_RELEASE_REFS="$REL_REFS" \
      FAKE_REL_TRIVYIGNORE="$rel_ti" \
      PREFLIGHT_SKIP_VERSION_PIN=1 \
      PREFLIGHT_SKIP_CHANGELOG_RECON=1 \
      bash scripts/ci/release-preflight.sh > "$WORK/out.txt" 2>&1 )
  got=$?
  rm -f "$REPO_DIR/.trivyignore"
  if [ "$got" != "$want" ]; then
    fail "$label: expected exit $want, got $got"
    sed 's/^/        /' "$WORK/out.txt" >&2
  elif ! grep -qF "$needle" "$WORK/out.txt"; then
    fail "$label: exit $got correct but output lacks '$needle'"
    sed 's/^/        /' "$WORK/out.txt" >&2
  else
    pass "$label (exit $got)"
  fi
}

# 1. The verdict names the ref it evaluated, and strips refs/heads/ so the
#    caller can pass either spelling.
expectref "verdict names the audited ref" 0 "READY to cut from release/1.7.x@" \
  refs/heads/release/1.7.x

# 2. On a release branch, the main-centric drift check does not manufacture a
#    finding no cut from that branch could act on.
expectref "release ref -> check 1 is NOT APPLICABLE, not a failure" 0 "NOT APPLICABLE" \
  release/1.7.x \
  "CVE-2099-0001" \
  "CVE-2099-0001
CVE-2099-0002"

# 3. ...and the exemption stays narrow: the same fixture on main is still the
#    #3039 hard failure it has always been.
expectref "main ref -> forward-port miss still blocks" 1 "main is MISSING suppressions" \
  refs/heads/main \
  "CVE-2099-0001" \
  "CVE-2099-0001
CVE-2099-0002"

# 4. A NOT READY verdict names the ref too -- an unnamed failure is as
#    ambiguous as an unnamed pass.
expectref "NOT READY names the audited ref" 1 "NOT READY to cut from main@" \
  main \
  "CVE-2099-0001" \
  "CVE-2099-0001
CVE-2099-0002"

echo
echo "release-preflight INFRA precedence (#3538)"

# --- exit 1 outranks exit 2 -------------------------------------------------
#   Every INFRA site exits the script immediately, which used to DISCARD the
#   `problems` the earlier checks had already counted. A run where check 1
#   found real forward-port drift and a later check could not be measured
#   reported exit 2 -- "retryable" -- when the true answer was "you are not
#   ready, and retrying will not help". Telling an operator to retry a definite
#   red is how a red gets laundered into a rerun, which is the same species of
#   defect as #3308 one layer along.
#
#   This is not hypothetical: it is exactly what surfaced when #3539's check 5
#   (which reports INFRA on a repo with no CHANGELOG.md) landed alongside the
#   ref-awareness cases above, whose synthetic repos have none. The state is
#   reproduced here on purpose rather than only skipped away, so the precedence
#   stays asserted after the skip that scopes those cases.
#
#   The pair matters in both directions. A definite red must survive a later
#   indeterminate (case 1), and an indeterminate must NOT be promoted into a
#   verdict when there is no blocking problem to promote (case 2) -- that would
#   turn "I could not measure" into "not ready", which is a different lie.
expectinfra() { # <label> <expected-exit> <expected-substring> <main-trivyignore> <rel-trivyignore>
  local label="$1" want="$2" needle="$3" main_ti="$4" rel_ti="$5" got
  [ -n "$main_ti" ] && printf '%s\n' "$main_ti" > "$REPO_DIR/.trivyignore"
  # No CHANGELOG.md in the fixture, and check 5 is NOT skipped -- so check 5
  # reports INFRA after check 1 has had its say.
  ( cd "$REPO_DIR" && PATH="$STUB:$PATH" \
      PREFLIGHT_REPO=artifact-keeper/artifact-keeper \
      PREFLIGHT_REF=main \
      FAKE_RELEASE_REFS="$REL_REFS" \
      FAKE_REL_TRIVYIGNORE="$rel_ti" \
      PREFLIGHT_SKIP_VERSION_PIN=1 \
      bash scripts/ci/release-preflight.sh > "$WORK/out.txt" 2>&1 )
  got=$?
  rm -f "$REPO_DIR/.trivyignore"
  if [ "$got" != "$want" ]; then
    fail "$label: expected exit $want, got $got"
    sed 's/^/        /' "$WORK/out.txt" >&2
  elif ! grep -qF "$needle" "$WORK/out.txt"; then
    fail "$label: exit $got correct but output lacks '$needle'"
    sed 's/^/        /' "$WORK/out.txt" >&2
  else
    pass "$label (exit $got)"
  fi
}

# 1. A blocking problem already counted, then a check that cannot be measured:
#    NOT READY wins. Retrying does not forward-port a suppression.
expectinfra "blocking problem then INFRA -> NOT READY (exit 1)" 1 \
  "blocking problem(s) found before a later check could not be measured" \
  "CVE-2099-0001" \
  "CVE-2099-0001
CVE-2099-0002"

# 2. ...and the transcript says the audit is incomplete rather than implying a
#    clean sweep of every check.
expectinfra "the incomplete-audit caveat is stated" 1 \
  "this audit is incomplete" \
  "CVE-2099-0001" \
  "CVE-2099-0001
CVE-2099-0002"

# 3. Nothing blocking counted: an unmeasurable check is still INFRA, never a
#    manufactured verdict and never a pass.
expectinfra "no blocking problem, then INFRA -> still INFRA (exit 2)" 2 \
  "INFRA: no CHANGELOG.md at the repo root" \
  "CVE-2099-0001" \
  "CVE-2099-0001"

echo
echo "release-preflight check 4 (#3339)"

# --- check 4 fixture --------------------------------------------------------
#   Check 4 asks: is this component's pinned version tag already published from
#   DIFFERENT sources? v1.7.2 was tagged with docker/scanner-adapter/VERSION at
#   1.2.2 while #3315 had re-pinned the trivy base image in
#   docker/Dockerfile.scanner-adapter. The tag's Docker Publish refused to
#   republish 1.2.2, which skipped every remaining manifest and stopped the
#   release chain on an immutable tag that then had to be deleted by hand.
#
#   The reason this needs a pre-tag check rather than trusting CI: the publish
#   job only evaluates the exact tag when `stable_requested` is true, which
#   needs a clean `refs/tags/v*`. Docker Publish on main passed on the very
#   same commit, and an `-rc.N` tag would have passed too. So the green path
#   here is not the interesting one -- case 2 is, and it must be able to fail.
#   Revert `bad` to `warn` on the changed-sources branch of check 4 and it goes
#   red.
#
#   Registry answers are replayed through the two probe-command overrides, so
#   there is no network, no docker daemon and no credential involved.
REPO4="$WORK/repo4"
mkdir -p "$REPO4/scripts/ci" "$REPO4/backend/src/api" "$REPO4/docker/scanner-adapter"
cp "$SCRIPT" "$REPO4/scripts/ci/release-preflight.sh"
cp "$(dirname "$SCRIPT")/release-commit-exemptions.sh" "$REPO4/scripts/ci/"
# Check 4's component table is a checked-in file shared with
# check-version-pin-bump.sh (#3754), so the fixture needs it too. An
# unreadable table reports INFRA rather than checking nothing, which is
# exactly what would happen here if this copy were dropped.
cp "$(dirname "$SCRIPT")/version-pinned-components.txt" "$REPO4/scripts/ci/"
printf 'version = "9.9.9"\n' > "$REPO4/Cargo.toml"
printf 'version = "9.9.9"\n' > "$REPO4/backend/src/api/openapi.rs"
printf 'name = "artifact-keeper-backend"\nversion = "9.9.9"\n' > "$REPO4/Cargo.lock"
printf '1.2.2\n' > "$REPO4/docker/scanner-adapter/VERSION"
printf 'FROM ghcr.io/artifact-keeper/trivy@sha256:aaa AS trivy\n' \
  > "$REPO4/docker/Dockerfile.scanner-adapter"
git -C "$REPO4" init -q
git -C "$REPO4" remote add origin https://github.com/artifact-keeper/artifact-keeper.git
git -C "$REPO4" -c user.email=t@t -c user.name=t add -A
git -C "$REPO4" -c user.email=t@t -c user.name=t commit -qm published
# The commit the published 1.2.2 image would be annotated with.
PUBLISHED_REV="$(git -C "$REPO4" rev-parse HEAD)"

# Now re-pin the base image WITHOUT bumping VERSION: the #3315 shape exactly.
printf 'FROM ghcr.io/artifact-keeper/trivy@sha256:bbb AS trivy\n' \
  > "$REPO4/docker/Dockerfile.scanner-adapter"
git -C "$REPO4" -c user.email=t@t -c user.name=t add -A
git -C "$REPO4" -c user.email=t@t -c user.name=t commit -qm 'repin trivy, no VERSION bump'
CHANGED_REV="$(git -C "$REPO4" rev-parse HEAD)"

# git stub: ls-remote succeeds with no release/* branches, and fetch is refused
# so a test can never reach the network for a commit it does not have.
STUB4="$WORK/bin4"; mkdir -p "$STUB4"
cat > "$STUB4/git" <<'STUBGIT4'
#!/usr/bin/env bash
for a in "$@"; do
  [ "$a" = "ls-remote" ] && exit 0
  [ "$a" = "fetch" ] && exit 1
done
exec /usr/bin/git "$@"
STUBGIT4
chmod +x "$STUB4/git"
cp "$STUB/gh" "$STUB4/gh"

# Probe stubs: replay $FAKE_TAG_STATE / $FAKE_TAG_REVISION.
PROBES="$WORK/probes"; mkdir -p "$PROBES"
cat > "$PROBES/state" <<'STUBSTATE'
#!/usr/bin/env bash
echo "${FAKE_TAG_STATE-absent}"
[ "${FAKE_TAG_STATE-absent}" = "indeterminate" ] && exit 1
exit 0
STUBSTATE
cat > "$PROBES/revision" <<'STUBREV'
#!/usr/bin/env bash
echo "${FAKE_TAG_REVISION-none}"
case "${FAKE_TAG_REVISION-none}" in
  [0-9a-f][0-9a-f]*) exit 0 ;;
  *) exit 1 ;;
esac
STUBREV
chmod +x "$PROBES/state" "$PROBES/revision"

expect4() { # <label> <expected-exit> <expected-substring>
  local label="$1" want="$2" needle="$3" got
  ( cd "$REPO4" && PATH="$STUB4:$PATH" \
      PREFLIGHT_REPO=artifact-keeper/artifact-keeper \
      PREFLIGHT_TAG_STATE_CMD="$PROBES/state" \
      PREFLIGHT_TAG_REVISION_CMD="$PROBES/revision" \
      PREFLIGHT_SKIP_CHANGELOG_RECON=1 \
      bash scripts/ci/release-preflight.sh >"$WORK/out.txt" 2>&1 )
  got=$?
  if [ "$got" != "$want" ]; then
    fail "$label: expected exit $want, got $got"
    sed 's/^/        /' "$WORK/out.txt" >&2
  elif ! grep -qF "$needle" "$WORK/out.txt"; then
    fail "$label: exit $got correct but output lacks '$needle'"
    sed 's/^/        /' "$WORK/out.txt" >&2
  else
    pass "$label (exit $got)"
  fi
}

# 1. GREEN, the ordinary case: the pinned version is not published yet, so the
#    cut will create it. Guards against a gate that blocks every release.
FAKE_TAG_STATE=absent \
  expect4 "adapter version unpublished -> READY" 0 "READY"

# 2. GREEN, the subtle one: the tag IS published, but from these exact sources.
#    An unchanged-source rebuild is legitimate (it re-points the floating tags
#    for base-image errata), so this must NOT be treated as a collision.
FAKE_TAG_STATE=present FAKE_TAG_REVISION="$CHANGED_REV" \
  expect4 "published, sources unchanged -> READY" 0 "READY"

# 3. THE REGRESSION (the v1.7.2 shape). Published from an earlier commit whose
#    scanner-adapter sources differ from HEAD, with VERSION still 1.2.2.
FAKE_TAG_STATE=present FAKE_TAG_REVISION="$PUBLISHED_REV" \
  expect4 "published, sources CHANGED -> NOT READY" 1 "NOT READY"

# 3b. ...and it must name the file that has to be bumped, not just fail.
FAKE_TAG_STATE=present FAKE_TAG_REVISION="$PUBLISHED_REV" \
  expect4 "collision names the VERSION file to bump" 1 "bump docker/scanner-adapter/VERSION"

# 4. Could not measure is NOT a readiness verdict -- an unreadable registry is
#    INFRA (exit 2), never a pass and never a failure. Same lesson as #3308.
FAKE_TAG_STATE=indeterminate \
  expect4 "registry unreadable -> INFRA" 2 "INFRA"

# 5. Published but with no provenance annotation is MEASURED, not infra: the
#    publish job hard-fails on it too, so it blocks rather than retries.
FAKE_TAG_STATE=present FAKE_TAG_REVISION=none \
  expect4 "published without provenance -> NOT READY" 1 "NOT READY"

echo
echo "release-preflight check 5 (#3537)"

# --- check 5 fixture --------------------------------------------------------
#   Check 5 reconciles the pending CHANGELOG section against
#   `<previous stable tag>..HEAD` in both directions. It exists because four
#   of the last eight releases shipped with wrong bookkeeping and the only
#   automated check asserted that a `## [X.Y.Z]` heading exists and is
#   non-empty -- which a section describing a DIFFERENT release also satisfies.
#
#   The three shapes below are the ones that actually shipped:
#     forward   an entry whose commits are not in the range (v1.7.1 left 8
#               already-shipped entries under [Unreleased]; v1.8.1 filed two
#               scanner-CVE fixes there instead of under [1.8.1])
#     backward  a commit in the range that no pending entry mentions (a PR
#               merged ~5h after the v1.7.3 tag filed its bullet under the
#               released `## [1.7.3]` heading)
#     no open [Unreleased] at all (#3433)
#
#   Case 4 is the counterweight: run AFTER the promotion and before the tag,
#   the same work sits under a `## [X.Y.Z]` heading for a version that has not
#   shipped. Reconciling against `[Unreleased]` alone would call every commit
#   in the range undocumented -- replayed against the v1.7.1 cut that is 27
#   false failures next to the one true one. Narrow the pending-section
#   definition back to `[Unreleased]` only and case 4 goes red.
#
#   The GitHub API is reached exactly once, for the PR -> closing-issue map,
#   and it is stubbed here. CHANGELOG entries cite ISSUE numbers while
#   squash-merge subjects carry PR numbers, so without that map nothing
#   resolves.
REPO5="$WORK/repo5"
mkdir -p "$REPO5/scripts/ci" "$REPO5/backend/src/api"
cp "$SCRIPT" "$REPO5/scripts/ci/release-preflight.sh"
cp "$(dirname "$SCRIPT")/release-commit-exemptions.sh" "$REPO5/scripts/ci/"
cp "$(dirname "$SCRIPT")/changelog-fragments.py" "$REPO5/scripts/ci/"
printf 'version = "9.9.9"\n' > "$REPO5/Cargo.toml"
printf 'version = "9.9.9"\n' > "$REPO5/backend/src/api/openapi.rs"
printf 'name = "artifact-keeper-backend"\nversion = "9.9.9"\n' > "$REPO5/Cargo.lock"
printf '# Changelog\n\n## [Unreleased]\n' > "$REPO5/CHANGELOG.md"
git -C "$REPO5" init -q
git -C "$REPO5" remote add origin https://github.com/artifact-keeper/artifact-keeper.git
git5() { git -C "$REPO5" -c user.email=t@t -c user.name=t "$@"; }
git5 add -A; git5 commit -qm "chore(release): prepare 9.9.8 (#100)"
git5 tag v9.9.8
git5 commit -q --allow-empty -m "fix(a): alpha (#101)"
git5 commit -q --allow-empty -m "fix(b): beta (#102)"
# The exempt commits carry REAL content, because the exemptions are a subject
# pattern AND a path set (#3829): a bump that edits shipped source is not a
# bump, and a commit that changes nothing is exempt from nothing. Appended to
# Cargo.lock rather than rewritten so check 2 still reads version 9.9.9 out of
# the first block.
printf '\n[[package]]\nname = "dep"\nversion = "1.1"\n' >> "$REPO5/Cargo.lock"
git5 add Cargo.lock; git5 commit -qm "chore: bump dep from 1.0 to 1.1 (#103)"
printf '# Changelog\n\n## [Unreleased]\n\n- **the late fix** (#202).\n' > "$REPO5/CHANGELOG.md"
git5 add CHANGELOG.md; git5 commit -qm "docs(changelog): record the late fix (#104)"
# PR 101 closes issue 201, PR 102 closes issue 202; the bump and the changelog
# commit close nothing.
CLOSES_MAP=$'101:201\n102:202\n103:\n104:'

expect5() { # <label> <expected-exit> <expected-substring> <changelog on stdin>
  local label="$1" want="$2" needle="$3" got
  cat > "$REPO5/CHANGELOG.md"
  ( cd "$REPO5" && PATH="$STUB4:$PATH" \
      PREFLIGHT_REPO=artifact-keeper/artifact-keeper \
      PREFLIGHT_SKIP_DOCKER_HEALTH=1 PREFLIGHT_SKIP_VERSION_PIN=1 \
      FAKE_CLOSES_MAP="${FAKE_CLOSES_MAP-$CLOSES_MAP}" \
      bash scripts/ci/release-preflight.sh >"$WORK/out.txt" 2>&1 )
  got=$?
  if [ "$got" != "$want" ]; then
    fail "$label: expected exit $want, got $got"
    sed 's/^/        /' "$WORK/out.txt" >&2
  elif ! grep -qF "$needle" "$WORK/out.txt"; then
    fail "$label: exit $got correct but output lacks '$needle'"
    sed 's/^/        /' "$WORK/out.txt" >&2
  else
    pass "$label (exit $got)"
  fi
}

# 1. Both directions satisfied: every entry's lead issue is closed by a PR in
#    the range, and every non-exempt PR in the range is cited. The dependency
#    bump is exempt and needs no entry. Guards against a gate that blocks
#    every cut.
expect5 "pending section reconciles -> READY" 0 "pending sections reconcile" << 'EOF'
# Changelog

## [Unreleased]

### Fixed
- **alpha is fixed** (#201). prose about alpha.
- **beta is fixed** (#202). prose about beta.

## [9.9.8] - 2026-01-01
- older work
EOF

# 2. THE FORWARD REGRESSION (v1.7.1 / v1.8.1). An entry whose work is not in
#    the range: it was left behind when its commits shipped, so it describes
#    some other release. Delete the forward direction and this goes green.
expect5 "entry referencing out-of-range work -> NOT READY" 1 "reference work that is NOT in" << 'EOF'
# Changelog

## [Unreleased]

### Fixed
- **alpha is fixed** (#201). prose about alpha.
- **beta is fixed** (#202). prose about beta.
- **something that already shipped** (#999). prose.

## [9.9.8] - 2026-01-01
- older work
EOF

# 3. THE BACKWARD REGRESSION (post-v1.7.3). A merged PR in the range that the
#    pending section does not mention -- because its bullet was filed under an
#    already-released heading. Delete the backward direction and this goes
#    green, and that is the direction no existing check has at all.
expect5 "commit in range with no pending entry -> NOT READY" 1 "are not described by the pending section" << 'EOF'
# Changelog

## [Unreleased]

### Fixed
- **alpha is fixed** (#201). prose about alpha.

## [9.9.8] - 2026-01-01
- older work
- **beta is fixed** (#202). filed under the RELEASED section, after the tag.
EOF

# 3b. THE RECURSION. A `docs(changelog):` commit cannot describe itself: its
#     entire content IS the changelog entry, so demanding an entry for it
#     produces another such commit, and so on. Real occurrence: cutting 1.8.2,
#     #3613 merged after the pending section was written and this check
#     correctly blocked; the fix added the missing entry and then blocked the
#     cut itself. Drop the `docs(changelog)` arm from the exemption and this
#     goes red.
expect5 "docs(changelog) commit is exempt -> READY" 0 "" << 'EOF'
# Changelog

## [Unreleased]

### Fixed
- **alpha is fixed** (#201). prose about alpha.
- **beta is fixed** (#202). prose about beta.
EOF

# 4. THE COUNTERWEIGHT. Run after the CHANGELOG promotion and before the tag,
#    the same work sits under `## [9.9.9]` -- a version newer than the previous
#    stable tag and therefore still pending. This must reconcile, or the check
#    is unusable at the last moment it can help.
expect5 "promoted-but-untagged section counts as pending -> READY" 0 "## [9.9.9]" << 'EOF'
# Changelog

## [Unreleased]

## [9.9.9] - 2026-08-24

### Fixed
- **alpha is fixed** (#201). prose about alpha.
- **beta is fixed** (#202). prose about beta.

## [9.9.8] - 2026-01-01
- older work
EOF

# 5. `### Sponsors` / `### Thank You` bullets credit the person who FILED an
#    issue. That is not a claim the work is in this range, and those sections
#    are mandatory in every release, so treating their references as entries
#    would fail every real cut.
expect5 "recognition sections are not entries -> READY" 0 "READY" << 'EOF'
# Changelog

## [Unreleased]

### Sponsors
- **Someone** ([@someone](https://github.com/someone))

### Thank You
- @reporter for reporting a bug filed long ago (#42)

### Fixed
- **alpha is fixed** (#201). prose about alpha.
- **beta is fixed** (#202). prose about beta.

## [9.9.8] - 2026-01-01
- older work
EOF

# 6. No open `## [Unreleased]` at all (#3433): there is nothing to reconcile
#    against, which is blocking rather than vacuously clean.
expect5 "no [Unreleased] section -> NOT READY" 1 "nothing to reconcile" << 'EOF'
# Changelog

## [9.9.8] - 2026-01-01
- older work
EOF

# 7. Could not measure is NOT a readiness verdict. Without the PR -> issue map
#    every entry would look unresolved, so a failed query must be INFRA and
#    never a pass -- the same lesson as #3308.
FAKE_GRAPHQL_FAIL=1 \
  expect5 "PR->issue map unqueryable -> INFRA" 2 "INFRA" << 'EOF'
# Changelog

## [Unreleased]

### Fixed
- **alpha is fixed** (#201). prose.
EOF

# 8. FRAGMENTS (changes/unreleased/, one file per PR). Until the release prep
#    assembles them they ARE the pending section, so check 5 must read them:
#    with an empty [Unreleased] and the work described only by fragments, a
#    check that ignored them would call every commit in the range
#    undocumented (8a goes red). The rest pin that they are held to the same
#    two-way rule as bullets, that the transition shape (a legacy bullet next
#    to fragments) reconciles, and that an unreadable fragment is never a
#    pass.
POINTER_CL=$'# Changelog\n\n## [Unreleased]\n\nNew entries go in changes/unreleased/.\n\n## [9.9.8] - 2026-01-01\n- older work\n'
frag5() { # <issue> <section> [name]
  mkdir -p "$REPO5/changes/unreleased"
  printf -- '---\nsection: %s\nissues: [#%s]\n---\n- **fix %s** (#%s). prose.\n' \
    "$2" "$1" "$1" "$1" > "$REPO5/changes/unreleased/${3:-$1-fix-$1.md}"
}
frag5 201 Fixed
frag5 202 Fixed
expect5 "fragments are the pending section -> READY" 0 "pending fragments: 2" <<< "$POINTER_CL"

frag5 999 Fixed
expect5 "fragment referencing out-of-range work -> NOT READY" 1 "reference work that is NOT in" <<< "$POINTER_CL"
rm -f "$REPO5/changes/unreleased/999-fix-999.md"

rm -f "$REPO5/changes/unreleased/202-fix-202.md"
expect5 "legacy [Unreleased] bullet next to a fragment -> READY" 0 "pending sections reconcile" << 'EOF'
# Changelog

## [Unreleased]

### Fixed
- **beta is fixed** (#202). a PR opened before fragments existed.

## [9.9.8] - 2026-01-01
- older work
EOF

frag5 202 Bugfix
expect5 "fragment the assembler rejects -> NOT READY" 1 "the assembler rejects" <<< "$POINTER_CL"
frag5 202 Fixed

# 8e. After the prep wrote `## [9.9.9]`, a fragment still waiting is merged
#     work the release notes will not carry: said out loud, not blocking.
rm -f "$REPO5/changes/unreleased/201-fix-201.md"
expect5 "fragment left over after the prep -> READY with a note" 0 "still in changes/unreleased/" << 'EOF'
# Changelog

## [Unreleased]

## [9.9.9] - 2026-08-24

### Fixed
- **alpha is fixed** (#201). prose about alpha.

## [9.9.8] - 2026-01-01
- older work
EOF

mv "$REPO5/scripts/ci/changelog-fragments.py" "$WORK/changelog-fragments.py.aside"
expect5 "fragments but no fragment reader -> INFRA" 2 "INFRA" <<< "$POINTER_CL"
mv "$WORK/changelog-fragments.py.aside" "$REPO5/scripts/ci/changelog-fragments.py"
rm -rf "$REPO5/changes"

# 9. THE TWO GATES AGREE (#3829). Check 5's exemption set is the release-branch
#    gate's path C, and it is a subject pattern AND a path set. These two cases
#    pin both halves; their siblings on the branch-gate side live in
#    test-check-release-branch-commits.sh.
#
# 9a. A pure tooling forward-port keeps the subject of the commit it was picked
#     from (`git cherry-pick -x` of a `feat(ci): ...`), so before #3829 check 5
#     demanded a CHANGELOG entry for a change that ships nothing to a user --
#     and the honest workaround was to retitle the pick. Every changed path is
#     a CI path, so it is exempt whatever the subject says.
mkdir -p "$REPO5/.github/workflows"
printf 'name: ci\n' > "$REPO5/.github/workflows/tooling.yml"
printf 'echo forward-ported\n' > "$REPO5/scripts/ci/tooling.sh"
git5 add .github/workflows/tooling.yml scripts/ci/tooling.sh
git5 commit -qm "feat(ci): forward-port the release tooling (#105)"
CLOSES_MAP=$'101:201\n102:202\n103:\n104:\n105:'
expect5 "CI/workflow-only commit is exempt whatever its subject -> READY" 0 \
  "pending sections reconcile" << 'EOF'
# Changelog

## [Unreleased]

### Fixed
- **alpha is fixed** (#201). prose about alpha.
- **beta is fixed** (#202). prose about beta.

## [9.9.8] - 2026-01-01
- older work
EOF

# 9b. ...and the path half stays narrow, in the direction that matters: a
#     `chore(release):` SUBJECT over a commit that also edits shipped source is
#     not a release prep. The old subject-only rule waved this through while
#     the branch gate refused it; both now refuse it, and the refusal names the
#     rule rather than leaving the operator to guess.
printf 'sneaky\n' > "$REPO5/backend/src/sneaky.rs"
git5 add backend/src/sneaky.rs
git5 commit -qm "chore(release): prepare 9.9.9 (#106)"
CLOSES_MAP=$'101:201\n102:202\n103:\n104:\n105:\n106:'
expect5 "chore(release) that also edits source is NOT exempt -> NOT READY" 1 \
  "outside the release prep path set" << 'EOF'
# Changelog

## [Unreleased]

### Fixed
- **alpha is fixed** (#201). prose about alpha.
- **beta is fixed** (#202). prose about beta.

## [9.9.8] - 2026-01-01
- older work
EOF

# 10. A range that cannot be bounded is also indeterminate, not clean: a clone
#    with no tags has no previous stable tag to measure from.
REPO5B="$WORK/repo5b"
cp -r "$REPO5" "$REPO5B"
git -C "$REPO5B" tag -d v9.9.8 >/dev/null
( cd "$REPO5B" && PATH="$STUB4:$PATH" PREFLIGHT_REPO=x/y \
    PREFLIGHT_SKIP_DOCKER_HEALTH=1 PREFLIGHT_SKIP_VERSION_PIN=1 \
    FAKE_CLOSES_MAP="$CLOSES_MAP" \
    bash scripts/ci/release-preflight.sh >"$WORK/out.txt" 2>&1 )
rc=$?
if [ "$rc" = "2" ] && grep -qF "no previous stable tag" "$WORK/out.txt"; then
  pass "no previous stable tag -> INFRA (exit 2)"
else
  fail "no previous stable tag: expected exit 2 with INFRA, got $rc"
  sed 's/^/        /' "$WORK/out.txt" >&2
fi

# 11. A commit rebase-merged onto a release line keeps its cherry-picked
#     subject, which can end in the ISSUE number it fixes rather than a PR
#     number (`fix(c): gamma (#203)`; 1.11.8 had two). Looking that number up
#     as a pull request is a NOT_FOUND error that used to fail the whole
#     PR -> issue query and turn every line cut INFRA. An entry citing the
#     issue accounts for the commit.
REPO5C="$WORK/repo5c"
cp -r "$REPO5" "$REPO5C"
# Back to the base fixture (#101-#104): later cases add #105 and #106 to REPO5.
git -C "$REPO5C" reset -q --hard "$(git -C "$REPO5C" log --format=%H -1 --grep='(#104)$')"
git -C "$REPO5C" -c user.email=t@t -c user.name=t commit -q --allow-empty -m "fix(c): gamma (#203)"
cat > "$REPO5C/CHANGELOG.md" << 'EOF'
# Changelog

## [Unreleased]

### Fixed
- **alpha is fixed** (#201). prose about alpha.
- **beta is fixed** (#202). prose about beta.
- **gamma is fixed** (#203). prose about gamma.

## [9.9.8] - 2026-01-01
- older work
EOF
( cd "$REPO5C" && PATH="$STUB4:$PATH" PREFLIGHT_REPO=artifact-keeper/artifact-keeper \
    PREFLIGHT_SKIP_DOCKER_HEALTH=1 PREFLIGHT_SKIP_VERSION_PIN=1 \
    FAKE_CLOSES_MAP="$CLOSES_MAP" FAKE_ISSUE_NUMBER=203 \
    bash scripts/ci/release-preflight.sh >"$WORK/out.txt" 2>&1 )
rc=$?
if [ "$rc" = "0" ] && grep -qF "pending sections reconcile" "$WORK/out.txt"; then
  pass "range subject ending in an issue number -> READY (exit 0)"
else
  fail "range subject ending in an issue number: expected exit 0, got $rc"
  sed 's/^/        /' "$WORK/out.txt" >&2
fi

# 11b. A merged PR GitHub can no longer resolve (its author's account was
#     deleted: #6407 since 2026-11-21). GraphQL answers its alias with null
#     plus a NOT_FOUND error next to the data for every other PR, and that one
#     error used to fail the whole query and leave check 5 INFRA on main. Now
#     the partial data is read, the PR is named in the output, and it is still
#     reconciled by its own number: never silently dropped. Any other error,
#     or a NOT_FOUND that is not on a PR alias, still fails closed.
run5c() { # <changelog>; FAKE_* from the caller's environment
  printf '%s\n' "$1" > "$REPO5C/CHANGELOG.md"
  ( cd "$REPO5C" && PATH="$STUB4:$PATH" PREFLIGHT_REPO=artifact-keeper/artifact-keeper \
      PREFLIGHT_SKIP_DOCKER_HEALTH=1 PREFLIGHT_SKIP_VERSION_PIN=1 \
      FAKE_CLOSES_MAP="$CLOSES_MAP" FAKE_ISSUE_NUMBER=203 \
      bash scripts/ci/release-preflight.sh >"$WORK/out.txt" 2>&1 )
}
expect5c() { # <label> <want exit> <changelog> <needle>...
  local label="$1" want="$2" cl="$3" rc n missing=""
  shift 3
  run5c "$cl"; rc=$?
  for n in "$@"; do grep -qF -- "$n" "$WORK/out.txt" || missing+=" '$n'"; done
  if [ "$rc" != "$want" ] || [ -n "$missing" ]; then
    fail "$label: expected exit $want, got $rc; missing:${missing:- none}"
    sed 's/^/        /' "$WORK/out.txt" >&2
  else
    pass "$label (exit $rc)"
  fi
}
CL5C_BY_PR='# Changelog

## [Unreleased]

### Fixed
- **alpha is fixed** (#201). prose about alpha.
- **beta is fixed** (#102). cites the PR: its closing issue cannot be looked up.
- **gamma is fixed** (#203). prose about gamma.'
CL5C_BY_ISSUE='# Changelog

## [Unreleased]

### Fixed
- **alpha is fixed** (#201). prose about alpha.
- **beta is fixed** (#202). prose about beta.
- **gamma is fixed** (#203). prose about gamma.'

FAKE_UNRESOLVABLE_PRS=102 \
  expect5c "unresolvable PR cited by number -> READY, and named" 0 "$CL5C_BY_PR" \
  "unresolvable PRs (deleted or inaccessible): #102" "pending sections reconcile" "1 unresolvable"
FAKE_UNRESOLVABLE_PRS="101 102" \
  expect5c "several unresolvable PRs are all named" 1 "$CL5C_BY_PR" \
  "unresolvable PRs (deleted or inaccessible): #101, #102"
# Its closing issue is unknown, so an entry citing only the issue does not
# account for it: both directions still flag it rather than dropping it.
FAKE_UNRESOLVABLE_PRS=102 \
  expect5c "unresolvable PR cited only by its issue -> NOT READY" 1 "$CL5C_BY_ISSUE" \
  "unresolvable PRs (deleted or inaccessible): #102" "reference work that is NOT in" "  - #102"
FAKE_UNRESOLVABLE_PRS=102 FAKE_GRAPHQL_ERROR_TYPE=FORBIDDEN \
  expect5c "a non-NOT_FOUND error on a PR alias -> INFRA" 2 "$CL5C_BY_PR" \
  "INFRA: could not resolve the PR->closing-issue map" "FORBIDDEN"
FAKE_GRAPHQL_RAW='{"data":{"repository":null},"errors":[{"type":"NOT_FOUND","path":["repository"],"message":"Could not resolve to a Repository"}]}' \
  expect5c "NOT_FOUND on the repository, not a PR alias -> INFRA" 2 "$CL5C_BY_PR" \
  "INFRA: could not resolve the PR->closing-issue map" "no data.repository"
FAKE_GRAPHQL_RAW='{"data":{"repository":{"p0":null}},"errors":[{"type":"NOT_FOUND","path":["repository","p0"]},{"type":"RATE_LIMITED","message":"slow down"}]}' \
  expect5c "a tolerable NOT_FOUND next to another error -> INFRA" 2 "$CL5C_BY_PR" \
  "INFRA: could not resolve the PR->closing-issue map" "RATE_LIMITED"
FAKE_GRAPHQL_RAW='502 Bad Gateway' \
  expect5c "a non-JSON response -> INFRA" 2 "$CL5C_BY_PR" "INFRA" "not valid JSON"
FAKE_GRAPHQL_RAW=' ' FAKE_GRAPHQL_RC=0 \
  expect5c "an empty response with exit 0 -> INFRA" 2 "$CL5C_BY_PR" "INFRA" "empty response"
FAKE_GRAPHQL_RAW='{"data":{"repository":{}}}' FAKE_GRAPHQL_RC=1 \
  expect5c "gh fails with no GraphQL errors -> INFRA" 2 "$CL5C_BY_PR" "INFRA" "no GraphQL errors"

# 12. BACKED-OUT PRS (#6363). A PR and its full revert, both in range, cancel
#     out: neither ships, so neither can carry an entry, and before this every
#     such cut needed a hand-written citation PR (#6251 for 1.12.2). A pair
#     cancels only on an EXACT inverse (git patch-id), so a partial back-out
#     still needs its entry, and a reapply leaves the original PR to cite.
REPO5D="$WORK/repo5d"
cp -r "$REPO5" "$REPO5D"
git -C "$REPO5D" reset -q --hard "$(git -C "$REPO5D" log --format=%H -1 --grep='(#104)$')"
git5d() { git -C "$REPO5D" -c user.email=t@t -c user.name=t "$@"; }
BASE_CL='# Changelog

## [Unreleased]

### Fixed
- **alpha is fixed** (#201). prose about alpha.
- **beta is fixed** (#202). prose about beta.

## [9.9.8] - 2026-01-01
- older work'
run5d() { # <closes map>: runs check 5 on REPO5D with BASE_CL
  printf '%s\n' "$BASE_CL" > "$REPO5D/CHANGELOG.md"
  ( cd "$REPO5D" && PATH="$STUB4:$PATH" PREFLIGHT_REPO=artifact-keeper/artifact-keeper \
      PREFLIGHT_SKIP_DOCKER_HEALTH=1 PREFLIGHT_SKIP_VERSION_PIN=1 \
      FAKE_CLOSES_MAP="$1" \
      bash scripts/ci/release-preflight.sh >"$WORK/out.txt" 2>&1 )
}
expect5d() { # <label> <want exit> <closes map> <needle> [absent needle]
  local rc absent=""
  [ -n "${5-}" ] && absent=" and no '$5'"
  run5d "$3"; rc=$?
  if [ "$rc" != "$2" ] || ! grep -qF -- "$4" "$WORK/out.txt" \
     || { [ -n "${5-}" ] && grep -qF -- "$5" "$WORK/out.txt"; }; then
    fail "$1: expected exit $2 with '$4'${absent}, got $rc"
    sed 's/^/        /' "$WORK/out.txt" >&2
  else
    pass "$1 (exit $rc)"
  fi
}
MAP5D=$'101:201\n102:202\n103:\n104:'

# 12a. `git revert` of a PR, merged as its own PR: both cancel -> READY.
mkdir -p "$REPO5D/backend/src"
printf 'pub fn x() {}\n' > "$REPO5D/backend/src/x.rs"
git5d add backend/src/x.rs; git5d commit -qm "feat(x): add x (#107)"
git5d revert --no-edit HEAD >/dev/null
git5d commit -q --amend -m "Revert \"feat(x): add x (#107)\" (#108)" \
  -m "This reverts commit $(git5d rev-parse HEAD~1)."
MAP5D+=$'\n107:301\n108:'
expect5d "a PR and its full revert in range cancel out -> READY" 0 "$MAP5D" \
  "#107 cancels out with #108"

# 12b. A back-out that GitHub's revert button wrote (`Reverts owner/repo#N`
#      body, no `This reverts commit`) is paired by the PR number it cites.
printf 'pub fn y() {}\n' > "$REPO5D/backend/src/y.rs"
git5d add backend/src/y.rs; git5d commit -qm "feat(y): add y (#109)"
git5d rm -q backend/src/y.rs
git5d commit -qm "fix(y): back out y (#110)" -m "Reverts artifact-keeper/artifact-keeper#109"
MAP5D+=$'\n109:302\n110:'
expect5d "a back-out citing the PR number cancels out -> READY" 0 "$MAP5D" \
  "4 backed out" "only in part"

# 12b'. ...and an entry still leading with a cancelled PR's issue is a
#       warning, not a failure.
SAVED_CL="$BASE_CL"
BASE_CL="${BASE_CL/'prose about beta.'/'prose about beta.'
- **y is added** (#302). prose about y.}"
expect5d "an entry for a backed-out PR warns but stays READY" 0 "$MAP5D" \
  "still leads with #302, but #109 was backed out"
BASE_CL="$SAVED_CL"

# 12c. A PARTIAL back-out (#6235 shape) is not an inverse: both still need an
#      entry, and the near miss is named.
printf 'pub fn z1() {}\n' > "$REPO5D/backend/src/z1.rs"
printf 'pub fn z2() {}\n' > "$REPO5D/backend/src/z2.rs"
git5d add backend/src; git5d commit -qm "feat(z): add z1 and z2 (#111)"
git5d rm -q backend/src/z2.rs
git5d commit -qm "fix(z): back out z2 from #111 (#112)"
MAP5D+=$'\n111:303\n112:'
expect5d "a partial back-out does not cancel -> NOT READY" 1 "$MAP5D" \
  "#112 backs out #111 only in part"

# 12d. A REAPPLY. #114 reverts #113 and #115 reverts #114: the change ships
#      again, so #113 still needs its entry; #114 and #115 cancel.
git -C "$REPO5D" reset -q --hard HEAD~2
printf 'pub fn w() {}\n' > "$REPO5D/backend/src/w.rs"
git5d add backend/src/w.rs; git5d commit -qm "feat(w): add w (#113)"
git5d revert --no-edit HEAD >/dev/null
git5d commit -q --amend -m "Revert \"feat(w): add w (#113)\" (#114)" -m "This reverts commit $(git5d rev-parse HEAD~1)."
git5d revert --no-edit HEAD >/dev/null
git5d commit -q --amend -m "Reapply \"feat(w): add w (#113)\" (#115)" -m "This reverts commit $(git5d rev-parse HEAD~1)."
MAP5D=$'101:201\n102:202\n103:\n104:\n107:301\n108:\n109:302\n110:\n113:304\n114:\n115:'
expect5d "a reapply leaves the original PR to cite -> NOT READY" 1 "$MAP5D" \
  "  - #113" "#113 cancels out"
BASE_CL="${BASE_CL/'prose about beta.'/'prose about beta.'
- **w is back** (#304). prose about w.}"
expect5d "...and citing it reconciles -> READY" 0 "$MAP5D" "#114 cancels out with #115"

echo
echo "release-preflight check 6 (curated notes finished, #4468)"

# Check 6 reads .github/release-notes/<Cargo.toml version>.md. The base
# fixture (version 9.9.9, green publish, checks 4 and 5 skipped) is READY, so
# these exit codes are a statement about check 6 alone. Delete the `bad` in
# check 6 and case 6a goes green; widen its pattern and 6b goes red.
mkdir -p "$REPO_DIR/.github/release-notes"

# 6a. THE REGRESSION: a TODO hidden in an HTML comment still blocks.
printf '# Artifact Keeper 9.9.9\n\nText.\n<!-- TODO(W5): add #1234 -->\n' \
  > "$REPO_DIR/.github/release-notes/9.9.9.md"
expect "notes with a hidden TODO -> NOT READY" 1 "unfinished markers"

# 6b. Finished notes pass, including prose that merely contains the letters
#     ("todolist", "drafted") -- matching is
#     whole-word and uppercase.
printf '# Artifact Keeper 9.9.9\n\nThe plan was drafted early; see the todolist.\n' \
  > "$REPO_DIR/.github/release-notes/9.9.9.md"
expect "finished notes -> READY" 0 "has no TODO or DRAFT markers"

# 6c. A DRAFT banner blocks too.
printf '<!-- DRAFT for the 9.9.9 cut -->\n# Artifact Keeper 9.9.9\n' \
  > "$REPO_DIR/.github/release-notes/9.9.9.md"
expect "notes marked DRAFT -> NOT READY" 1 "unfinished markers"

# 6d. No notes file for the version is reported, not blocked.
rm -f "$REPO_DIR/.github/release-notes/9.9.9.md"
expect "no notes file yet -> READY (noted)" 0 "does not exist yet"

echo
echo "release-preflight check 7 (end-to-end proof for every closed bug)"

# Check 7 runs scripts/ci/check-e2e-proof.py milestone (its own logic has its
# own self-test, test-check-e2e-proof.sh). These cases pin the WIRING: which
# milestone and tests ref it asks about, and how its three exit codes map onto
# the preflight's in each mode. The base fixture is READY with checks 4 and 5
# skipped, so the exit codes are a statement about check 7 alone. The fake
# records its arguments and replays $FAKE_E2E_RC.
FAKE_E2E="$WORK/fake-check-e2e-proof.py"
cat > "$FAKE_E2E" <<'FAKE'
import os, sys
open(os.environ["FAKE_E2E_ARGS"], "w").write(" ".join(sys.argv[1:]) + "\n")
rc = int(os.environ.get("FAKE_E2E_RC", "0"))
if rc == 1:
    print("  #4242   MISSING   no tier, suite or exemption (#4243): a bug")
    print("  totals: MISSING 1, covered 3")
elif rc == 2:
    print("INFRA: gh api graphql failed", file=sys.stderr)
sys.exit(rc)
FAKE
export FAKE_E2E_ARGS="$WORK/e2e-args.txt"

PREFLIGHT_E2E_PROOF_CMD="$FAKE_E2E" FAKE_E2E_RC=1 \
  expect "7a. missing proof, default mode -> READY with a warning (advisory)" 0 "(advisory; PREFLIGHT_E2E_PROOF_MODE=enforce blocks)"
if grep -qF "#4242   MISSING" "$WORK/out.txt"; then pass "7a. the advisory run still lists the missing bug"; else fail "7a. missing bug not listed"; fi
if grep -qF "milestone --milestone 9.9.9 --repo artifact-keeper/artifact-keeper --tests-ref main" "$FAKE_E2E_ARGS"; then
  pass "7a. asks about the Cargo.toml milestone with tests at main"
else
  fail "7a. wrong arguments: $(cat "$FAKE_E2E_ARGS")"
fi
PREFLIGHT_E2E_PROOF_MODE=enforce PREFLIGHT_E2E_PROOF_CMD="$FAKE_E2E" FAKE_E2E_RC=1 \
  expect "7b. missing proof, enforce -> NOT READY" 1 "#4242   MISSING"
PREFLIGHT_E2E_PROOF_MODE=enforce PREFLIGHT_E2E_PROOF_CMD="$FAKE_E2E" FAKE_E2E_RC=0 \
  expect "7c. every bug proven, enforce -> READY" 0 "every closed bug in 9.9.9 has an end-to-end proof"
PREFLIGHT_E2E_PROOF_MODE=enforce PREFLIGHT_E2E_PROOF_CMD="$FAKE_E2E" FAKE_E2E_RC=2 \
  expect "7d. could not measure, enforce -> INFRA" 2 "INFRA: check 7 could not list"
PREFLIGHT_E2E_PROOF_CMD="$FAKE_E2E" FAKE_E2E_RC=2 \
  expect "7e. could not measure, advisory -> READY with a warning" 0 "check 7 could not be measured (advisory)"
PREFLIGHT_E2E_PROOF_MODE=enforce PREFLIGHT_E2E_PROOF_CMD="$WORK/absent.py" \
  expect "7f. script missing, enforce -> INFRA" 2 "check 7 cannot list"
PREFLIGHT_E2E_PROOF_MODE=bogus PREFLIGHT_E2E_PROOF_CMD="$FAKE_E2E" \
  expect "7g. unknown mode -> NOT READY (a typo must not disable the check)" 1 "neither advisory nor enforce"
PREFLIGHT_REF=release/9.9.x PREFLIGHT_E2E_PROOF_CMD="$FAKE_E2E" FAKE_E2E_RC=0 \
  expect "7h. a release line reads the same-named test branch" 0 "artifact-keeper-test@release/9.9.x"
PREFLIGHT_SKIP_E2E_PROOF=1 PREFLIGHT_E2E_PROOF_MODE=enforce PREFLIGHT_E2E_PROOF_CMD="$WORK/absent.py" \
  expect "7i. PREFLIGHT_SKIP_E2E_PROOF=1 -> not run" 0 "PREFLIGHT_SKIP_E2E_PROOF=1; skipped."

# 7j. The real script end to end, offline: a fixture test tree with one wired
#     tier, the gh stub answering the milestone list and query. Bug #300 is
#     covered, #301 is not; enforce blocks on #301 only.
TESTS7="$WORK/tests7"
mkdir -p "$TESTS7/deploy-test/harness/tiers/wired" "$TESTS7/.github/workflows"
printf 'PROFILES="x"\nORACLE="oracle.sh"\nCOVERS="300"\n' > "$TESTS7/deploy-test/harness/tiers/wired/manifest"
printf 'begin_test "FIX #300: ok"\n' > "$TESTS7/deploy-test/harness/tiers/wired/oracle.sh"
printf 'jobs:\n  dtf-gate:\n    strategy:\n      matrix:\n        include:\n          - group: g\n            tiers: wired\n' \
  > "$TESTS7/.github/workflows/release-gate.yml"
e2e_issue() { printf '{"number":%s,"title":"bug %s","stateReason":"COMPLETED","labels":{"nodes":[{"name":"type:bug"}]},"closedByPullRequestsReferences":{"nodes":[]}}' "$1" "$1"; }
e2e_graphql() { printf '{"data":{"repository":{"milestone":{"issues":{"pageInfo":{"hasNextPage":false,"endCursor":null},"nodes":[%s]}}}}}' "$1"; }
REAL_E2E="$(dirname "$SCRIPT")/check-e2e-proof.py"
PREFLIGHT_E2E_PROOF_MODE=enforce PREFLIGHT_E2E_PROOF_CMD="$REAL_E2E" PREFLIGHT_TESTS_DIR="$TESTS7" \
  FAKE_E2E_MILESTONES='[{"number":9,"title":"9.9.9"}]' FAKE_E2E_GRAPHQL="$(e2e_graphql "$(e2e_issue 300),$(e2e_issue 301)")" \
  expect "7j. real script: one bug without a proof -> NOT READY" 1 "#301    MISSING"
PREFLIGHT_E2E_PROOF_MODE=enforce PREFLIGHT_E2E_PROOF_CMD="$REAL_E2E" PREFLIGHT_TESTS_DIR="$TESTS7" \
  FAKE_E2E_MILESTONES='[{"number":9,"title":"9.9.9"}]' FAKE_E2E_GRAPHQL="$(e2e_graphql "$(e2e_issue 300)")" \
  expect "7k. real script: every bug covered by a wired tier -> READY" 0 "every closed bug in 9.9.9"

echo "release-preflight check 8 (nightly full gate result, #6075)"

# A fixture line: GREEN (code, measured green by the nightly) <- PREP (only
# CHANGELOG, release notes and the X.Y.Z bump) <- CODE (a real change).
# Check 8 is advisory, so every case exits 0; the assertions are about what
# it says.
REPO8="$WORK/repo8"
git clone -q "$REPO_DIR" "$REPO8"
git -C "$REPO8" remote set-url origin https://github.com/artifact-keeper/artifact-keeper.git
c8() { git -C "$REPO8" -c user.email=t@t -c user.name=t commit -qam "$1" && git -C "$REPO8" rev-parse HEAD; }
echo 'fn a() {}' > "$REPO8/lib.rs"; git -C "$REPO8" add lib.rs
SHA_GREEN="$(c8 'code: measured green')"
mkdir -p "$REPO8/.github/release-notes"; echo notes > "$REPO8/.github/release-notes/9.9.10.md"
echo '## [9.9.10]' > "$REPO8/CHANGELOG.md"; git -C "$REPO8" add -A
for f in Cargo.toml backend/src/api/openapi.rs Cargo.lock; do sed -i 's/9\.9\.9/9.9.10/' "$REPO8/$f"; done
SHA_PREP="$(c8 'chore(release): 9.9.10')"
SAVED_REPO_DIR="$REPO_DIR"; REPO_DIR="$REPO8"
U=https://g/runs/1
# with_nightly <sha> <state> <expect args...>: the nightly status on one commit.
with_nightly() {
  local v="FAKE_NIGHTLY_$1"; export "$v=$2 $U"; shift 2
  expect "$@"; unset "$v"
}

with_nightly "$SHA_PREP" success "8a. green on HEAD -> ok" 0 "the nightly full gate was green on this commit"
with_nightly "$SHA_GREEN" success "8b. a bookkeeping-only prep on a green commit -> ok" 0 "differs from it only in release bookkeeping"
with_nightly "$SHA_GREEN" failure "8c. red on the commit the prep sits on -> warn, still READY" 0 "the nightly full gate was FAILURE on ${SHA_GREEN:0:7}"

echo 'fn b() {}' >> "$REPO8/lib.rs"; SHA_CODE="$(c8 'code after the prep')"
with_nightly "$SHA_GREEN" success "8d. a code change since the green commit -> warn, names the commit to cut from" 0 "is ${SHA_GREEN:0:7} (code: measured green)"
if grep -qF "no nightly full gate result for this commit" "$WORK/out.txt"; then pass "8d. says HEAD itself is not covered"; else fail "8d. no 'not covered' warning"; fi

git -C "$REPO8" reset -q --hard "$SHA_GREEN"
sed -i 's/^version = "9.9.9"$/version = "9.9.9"\nserde = "1"/' "$REPO8/Cargo.toml"; SHA_DEP="$(c8 'deps: add serde')"
with_nightly "$SHA_GREEN" success "8e. a Cargo.toml change that is not the version line is not bookkeeping" 0 "no nightly full gate result for this commit"
[ -n "$SHA_DEP" ] && [ -n "$SHA_CODE" ] || fail "8. fixture commits"

FAKE_NIGHTLY_FAIL=1 \
  expect "8f. the statuses API fails -> warn, never INFRA" 0 "check 8 not measured (advisory)"
PREFLIGHT_SKIP_NIGHTLY_GATE=1 FAKE_NIGHTLY_FAIL=1 \
  expect "8g. PREFLIGHT_SKIP_NIGHTLY_GATE=1 -> not run" 0 "PREFLIGHT_SKIP_NIGHTLY_GATE=1; skipped."
REPO_DIR="$SAVED_REPO_DIR"

echo
if [ "$fails" -eq 0 ]; then
  echo "all release-preflight cases passed"
  exit 0
fi
echo "$fails case(s) failed"
exit 1
