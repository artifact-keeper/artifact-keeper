#!/usr/bin/env bash
#
# Self-test for scripts/ci/triage-report.sh (#6948).
#
# A stub `gh` serves API-shaped JSON fixtures, applies the script's own --jq
# filters through jq (so the filters are tested too), and records every
# write (label create, issue create, edit and close). No network, ~1s.
#
# What must hold: pull requests, bot-authored issues and the report issues
# themselves are not counted; an outside issue counts as answered only when a
# team member (author_association, a public member or TRIAGE_TEAM) commented,
# never a bot or another outsider; only outside issues older than 3 days are
# listed; titles never carry a live @mention; the week is the Monday of the
# current UTC week; an existing report for the week is edited, not
# duplicated; older reports are closed; a failed API read fails the run.
#
# Usage: bash scripts/ci/test-triage-report.sh
set -uo pipefail

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/triage-report.sh"
[[ -f "$SCRIPT" ]] || { echo "cannot find triage-report.sh next to this test" >&2; exit 2; }
command -v jq > /dev/null || { echo "jq is required" >&2; exit 2; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
fails=0
pass() { printf '  PASS  %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; fails=$((fails + 1)); }
check() { # check <description> <command...>
  local what="$1"; shift
  if "$@"; then pass "$what"; else fail "$what"; fi
}

FX="$WORK/fx"
STUB="$WORK/bin"
mkdir -p "$FX" "$STUB"

cat > "$STUB/gh" << 'STUBGH'
#!/usr/bin/env bash
echo "$*" >> "$FAKE_CALLS"
case "$1 $2" in
  "label create") exit 0 ;;
  "issue create") echo "https://github.com/acme/widgets/issues/${FAKE_NEW_NUMBER:-999}"; exit 0 ;;
  "issue edit" | "issue close") exit 0 ;;
esac
[[ "$1" == api ]] || exit 0
shift
path="" filter="."
while [[ $# -gt 0 ]]; do
  case "$1" in
    --paginate) ;;
    --jq) filter="$2"; shift ;;
    *) path="$1" ;;
  esac
  shift
done
case "$path" in
  */labels/*) [[ "${FAKE_LABEL_MISSING:-0}" == 1 ]] && exit 1; echo '{}'; exit 0 ;;
  *"issues?state=open&labels="*) file=reports.json ;;
  *"issues?state=open"*) [[ "${FAKE_OPEN_FAIL:-0}" == 1 ]] && exit 1; file="${FAKE_OPEN_FILE:-open.json}" ;;
  *"issues?state=all"*) file=recent.json ;;
  */comments*) n="${path#*/issues/}"; file="comments-${n%%/*}.json" ;;
  */milestones*) file=milestones.json ;;
  orgs/*/public_members*) file=members.json ;;
  *) exit 1 ;;
esac
[[ -f "$FAKE_FX/$file" ]] || { echo '[]' | jq -r "$filter"; exit 0; }
jq -r "$filter" "$FAKE_FX/$file"
STUBGH
chmod +x "$STUB/gh"

# issue <number> <title> <author> <type> <assoc> <created> <comments> <labels csv> <milestone|-> [closed_at] [pr]
issue() {
  jq -n --argjson n "$1" --arg t "$2" --arg a "$3" --arg ty "$4" --arg as "$5" \
    --arg c "$6" --argjson cm "$7" --arg l "$8" --arg m "$9" --arg cl "${10:-}" --arg pr "${11:-}" '
    {number: $n, title: $t, state: (if $cl == "" then "open" else "closed" end),
     created_at: $c, closed_at: (if $cl == "" then null else $cl end), comments: $cm,
     user: {login: $a, type: $ty}, author_association: $as,
     labels: ($l | split(",") | map(select(length > 0) | {name: .})),
     milestone: (if $m == "-" then null else {title: $m} end)}
    + (if $pr == "" then {} else {pull_request: {url: "x"}} end)'
}
comment() { jq -n --arg a "$1" --arg ty "$2" --arg as "$3" '{user: {login: $a, type: $ty}, author_association: $as}'; }

{
  issue 101 "p0 one" alice User MEMBER 2026-11-01T00:00:00Z 0 "priority:p0" 1.13.1
  issue 102 "p0 two" alice User OWNER 2026-11-02T00:00:00Z 0 "priority:p0" 1.14.0
  issue 103 "insider, no priority" alice User COLLABORATOR 2026-11-03T00:00:00Z 0 "" -
  issue 201 "outside old, ping @someone" outsider1 User NONE 2026-11-30T12:00:00Z 0 "priority:p2" 1.14.0
  issue 202 "outside young" outsider2 User CONTRIBUTOR 2026-12-06T00:00:00Z 0 "" -
  issue 203 "outside answered by member" outsider3 User NONE 2026-11-20T00:00:00Z 2 "priority:p3" -
  issue 204 "outside, only bot and outsider comments" outsider4 User NONE 2026-11-25T00:00:00Z 2 "" -
  issue 205 "team via TRIAGE_TEAM" teamlogin User CONTRIBUTOR 2026-12-01T00:00:00Z 0 "priority:p2" -
  issue 206 "bot issue" "dependabot[bot]" Bot NONE 2026-11-01T00:00:00Z 0 "" -
  issue 207 "a pull request" outsider5 User NONE 2026-11-01T00:00:00Z 0 "" - "" pr
  issue 208 "outside answered by public member" outsider6 User NONE 2026-11-10T00:00:00Z 1 "priority:p1" -
  issue 300 "Triage report: week of 2026-11-30" "github-actions[bot]" Bot NONE 2026-11-30T13:00:00Z 0 "triage-report" -
} | jq -s . > "$FX/open.json"
{
  issue 202 "outside young" outsider2 User CONTRIBUTOR 2026-12-06T00:00:00Z 0 "" -
  issue 205 "team via TRIAGE_TEAM" teamlogin User CONTRIBUTOR 2026-12-01T00:00:00Z 0 "priority:p2" -
  issue 400 "opened and closed" alice User MEMBER 2026-12-03T00:00:00Z 0 "" - 2026-12-05T00:00:00Z
  issue 401 "closed only" alice User MEMBER 2026-11-01T00:00:00Z 0 "" - 2026-12-02T00:00:00Z
  issue 402 "closed before the window" alice User MEMBER 2026-10-01T00:00:00Z 0 "" - 2026-11-29T00:00:00Z
  issue 403 "a closed pull request" alice User MEMBER 2026-12-03T00:00:00Z 0 "" - 2026-12-04T00:00:00Z pr
  issue 301 "Triage report: week of 2026-11-30" "github-actions[bot]" Bot NONE 2026-12-01T13:00:00Z 0 "triage-report" - 2026-12-02T00:00:00Z
} | jq -s . > "$FX/recent.json"
jq -n '[{title: "1.13.1"}, {title: "1.14.0"}, {title: "Backlog"}]' > "$FX/milestones.json"
jq -n '[{login: "pubmember"}]' > "$FX/members.json"
{ comment outsider3 User NONE; comment bob User MEMBER; } | jq -s . > "$FX/comments-203.json"
{ comment "github-actions[bot]" Bot NONE; comment outsider9 User NONE; } | jq -s . > "$FX/comments-204.json"
comment pubmember User CONTRIBUTOR | jq -s . > "$FX/comments-208.json"
issue 300 "Triage report: week of 2026-11-30" "github-actions[bot]" Bot NONE 2026-11-30T13:00:00Z 0 "triage-report" - \
  | jq -s . > "$FX/reports.json"

MONDAY="$(jq -n '"2026-12-07T13:00:00Z" | fromdateiso8601')"
WEDNESDAY="$(jq -n '"2026-12-09T09:30:00Z" | fromdateiso8601')"

run() { # run <mode> [VAR=value...]
  local mode="$1"; shift
  : > "$WORK/calls"
  env PATH="$STUB:$PATH" FAKE_FX="$FX" FAKE_CALLS="$WORK/calls" GITHUB_REPOSITORY=acme/widgets \
    GITHUB_STEP_SUMMARY= TRIAGE_TEAM="teamlogin" TRIAGE_NOW_EPOCH="$MONDAY" "$@" \
    bash "$SCRIPT" "$mode" > "$WORK/out" 2> "$WORK/err"
}
has() { grep -qF -- "$1" "$WORK/out"; }
lacks() { ! grep -qF -- "$1" "$WORK/out"; }
called() { grep -qF -- "$1" "$WORK/calls"; }
not_called() { ! grep -qF -- "$1" "$WORK/calls"; }

echo "render"
run render
check "render exits 0" test -s "$WORK/out"
check "title names the Monday of the week" has "## Triage report: week of 2026-12-07"
check "opened in 7 days: 202, 205, 400 (not the PR, not the report)" has "| Issues opened in the last 7 days | 3 |"
check "closed in 7 days: 400, 401 (not 402, the PR or the report)" has "| Issues closed in the last 7 days | 2 |"
check "open issues exclude the PR and the report" has "| Open issues | 10 |"
check "no priority: 103, 202, 204, 206" has "| Open issues without a \`priority:*\` label | 4 |"
check "unanswered outside: 201, 202, 204; two older than 3 days" \
  has "| Outside-user issues with no org-member comment | 3 (2 older than 3 days) |"
check "p0 count against the cap" has "| Open \`priority:p0\` issues | 2 of a cap of 3 |"
check "milestone 1.13.1 count" has "| 1.13.1 | 1 |"
check "milestone 1.14.0 count" has "| 1.14.0 | 2 |"
check "an empty open milestone is still listed" has "| Backlog | 0 |"
check "no-milestone count" has "| (no milestone) | 7 |"
check "old outside issue is listed with its author and age" \
  has "- #201 outside old, ping &#64;someone (\`outsider1\`, opened 2026-11-30, 7 days)"
check "outside issue with only bot and outsider comments is listed" has "- #204 outside, only bot and outsider comments"
check "a 1-day-old outside issue is not listed as waiting" lacks "- #202 outside young (\`"
check "an issue answered by a member is not listed as waiting" lacks "#203 outside answered by member"
check "an issue answered by a public member is not listed" lacks "#208 outside answered"
check "a TRIAGE_TEAM author is not an outsider" lacks "teamlogin"
check "no live @mention in the body" lacks "@someone"
check "p0 issues are listed" has "- #102 p0 two"
check "the report issue is never listed" lacks "#300"
check "render makes no write" not_called "issue "

echo "week boundary"
run render TRIAGE_NOW_EPOCH="$WEDNESDAY"
check "a Wednesday run reports the same Monday" has "## Triage report: week of 2026-12-07"

echo "p0 cap"
jq '[.[] | if .number == 103 or .number == 202 then .labels += [{name: "priority:p0"}] else . end]' \
  "$FX/open.json" > "$FX/open-p0.json"
run render FAKE_OPEN_FILE=open-p0.json
check "four p0s are reported over the cap" has "| Open \`priority:p0\` issues | 4 of a cap of 3, over the cap |"

echo "publish: new week"
run publish FAKE_LABEL_MISSING=1 FAKE_NEW_NUMBER=999
check "publish exits 0" grep -qF "Created #999" "$WORK/out"
check "a missing label is created" called "label create triage-report"
check "the new issue gets the title and label" called "issue create -R acme/widgets --title Triage report: week of 2026-12-07 --label triage-report"
check "last week's report is closed as superseded" called "issue close 300 -R acme/widgets --reason completed --comment Superseded by #999."
check "nothing is edited" not_called "issue edit"

echo "publish: rerun in the same week"
issue 998 "Triage report: week of 2026-12-07" "github-actions[bot]" Bot NONE 2026-12-07T13:00:00Z 0 "triage-report" - \
  | jq -s --slurpfile old "$FX/reports.json" '. + $old[0]' > "$FX/reports.json.new"
mv "$FX/reports.json.new" "$FX/reports.json"
run publish
check "this week's report is edited" called "issue edit 998 -R acme/widgets --body-file"
check "no second report is created" not_called "issue create"
check "an existing label is not recreated" not_called "label create"
check "the older report is still closed" called "issue close 300"
check "this week's report is not closed" not_called "issue close 998"

echo "failure"
run publish FAKE_OPEN_FAIL=1
rc=$?
check "a failed API read exits 1" test "$rc" -eq 1
check "and writes nothing" not_called "issue "
run render GITHUB_REPOSITORY=not-a-repo
rc=$?
check "a malformed repository exits 2" test "$rc" -eq 2

if [[ "$fails" -gt 0 ]]; then
  echo "$fails check(s) failed"
  exit 1
fi
echo "all checks passed"
