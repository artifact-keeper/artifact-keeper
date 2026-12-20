#!/usr/bin/env bash
#
# Weekly triage report (#6948), run by .github/workflows/triage-report.yml.
#
# Creates or updates one issue titled "Triage report: week of YYYY-MM-DD"
# (the Monday of the current UTC week), labelled `triage-report`, and closes
# any older open report. The report gives:
#
#   * issues opened and closed in the last 7 days;
#   * total open issues;
#   * open issues without a `priority:*` label;
#   * open issues from outside users (not the team, not bots) that no team
#     member has commented on, listed once they are older than 3 days;
#   * the open `priority:p0` count against the cap (3, decision D1 in #6183);
#   * open issues per open milestone.
#
# Pull requests and the report issues themselves are left out of every count.
#
# Who counts as the team. GITHUB_TOKEN cannot list private org members, so an
# author (of an issue or a comment) is the team when its author_association
# is OWNER, MEMBER or COLLABORATOR, when it is a public member of the org, or
# when its login is in TRIAGE_TEAM (comma or space separated; the workflow
# passes the TRIAGE_TEAM repository variable). A bot is a user of type Bot or
# a login ending in [bot].
#
# Titles are copied with `@` written as `&#64;`, and authors are named
# without `@`, so the weekly edit never notifies anyone.
#
# Usage: triage-report.sh render    print the report body (Markdown) to stdout
#        triage-report.sh publish   render, then create or update the issue
#
# Env:
#   GITHUB_REPOSITORY  owner/name (set by Actions)
#   GH_TOKEN           token for gh (the workflow passes GITHUB_TOKEN)
#   TRIAGE_TEAM        extra team logins (optional)
#   TRIAGE_NOW_EPOCH   override "now" as a Unix time; for the self-test
#   TRIAGE_LIST_CAP    maximum issues listed per section (default 100)
#
# Exit: 0 done, 1 a gh call failed, 2 bad usage or environment.
set -euo pipefail

MODE="${1:-}"
case "$MODE" in
  render | publish) ;;
  *) echo "usage: $0 render|publish" >&2; exit 2 ;;
esac

REPO="${GITHUB_REPOSITORY:-}"
if [[ ! "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
  echo "GITHUB_REPOSITORY must be owner/name, got '${REPO}'" >&2
  exit 2
fi
ORG="${REPO%%/*}"
LABEL="triage-report"
P0_CAP=3
STALE_DAYS=3
LIST_CAP="${TRIAGE_LIST_CAP:-100}"
NOW_EPOCH="${TRIAGE_NOW_EPOCH:-$(date -u +%s)}"

for tool in gh jq; do
  command -v "$tool" > /dev/null || { echo "$tool is required" >&2; exit 2; }
done

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

WEEK_START="$(jq -nr --argjson now "$NOW_EPOCH" \
  '($now - ((($now | gmtime | .[6]) + 6) % 7) * 86400) | strftime("%Y-%m-%d")')"
SINCE="$(jq -nr --argjson now "$NOW_EPOCH" '($now - 7 * 86400) | strftime("%Y-%m-%dT%H:%M:%SZ")')"
TITLE="Triage report: week of ${WEEK_START}"

ISSUE_FIELDS='{number, title, state, created_at, closed_at, comments,
  author: .user.login, author_type: .user.type, assoc: .author_association,
  labels: [.labels[].name], milestone: (.milestone.title // null)}'

fetch() { # fetch <api path> <jq filter> <output file>
  if ! gh api --paginate "$1" --jq "$2" > "$3"; then
    echo "gh api $1 failed" >&2
    exit 1
  fi
}

fetch "repos/$REPO/issues?state=open&per_page=100" \
  ".[] | select(.pull_request | not) | $ISSUE_FIELDS" "$WORK/open.jsonl"
# `since` filters on updated_at, which is never earlier than created_at or
# closed_at, so this holds every issue opened or closed in the window.
fetch "repos/$REPO/issues?state=all&since=$SINCE&per_page=100" \
  ".[] | select(.pull_request | not) | $ISSUE_FIELDS" "$WORK/recent.jsonl"
fetch "repos/$REPO/milestones?state=open&per_page=100" '.[].title' "$WORK/milestones.txt"
# An org may hide its members; an empty or refused list only narrows "team".
gh api --paginate "orgs/$ORG/public_members?per_page=100" --jq '.[].login' \
  > "$WORK/members.txt" 2> /dev/null || : > "$WORK/members.txt"
tr ',' ' ' <<< "${TRIAGE_TEAM:-}" | tr -s ' ' '\n' | sed '/^$/d' >> "$WORK/members.txt"

jq -R -s 'split("\n") | map(select(length > 0))' "$WORK/members.txt" > "$WORK/team.json"
jq -s . "$WORK/open.jsonl" > "$WORK/open.json"
jq -s . "$WORK/recent.jsonl" > "$WORK/recent.json"
jq -R -s 'split("\n") | map(select(length > 0))' "$WORK/milestones.txt" > "$WORK/milestones.json"

# Outside issues, oldest first, with whether a team member has commented.
jq -r --slurpfile team "$WORK/team.json" --arg label "$LABEL" '
  def team: (.assoc | IN("OWNER", "MEMBER", "COLLABORATOR")) or (.author | IN($team[0][]));
  def bot: .author_type == "Bot" or (.author | endswith("[bot]"));
  .[] | select((.labels | index($label)) | not) | select((team or bot) | not)
  | "\(.number)\t\(.comments)"' "$WORK/open.json" > "$WORK/outside.tsv"

: > "$WORK/answered.txt"
while IFS=$'\t' read -r number comments; do
  [[ "$comments" -gt 0 ]] || continue
  fetch "repos/$REPO/issues/$number/comments?per_page=100" \
    '.[] | {author: .user.login, author_type: .user.type, assoc: .author_association}' \
    "$WORK/comments-$number.jsonl"
  if jq -s -e --slurpfile team "$WORK/team.json" '
      any(.[]; ((.assoc | IN("OWNER", "MEMBER", "COLLABORATOR")) or (.author | IN($team[0][])))
               and .author_type != "Bot" and ((.author | endswith("[bot]")) | not))' \
      "$WORK/comments-$number.jsonl" > /dev/null; then
    echo "$number" >> "$WORK/answered.txt"
  fi
done < "$WORK/outside.tsv"
cut -f1 "$WORK/outside.tsv" | jq -R -s 'split("\n") | map(select(length > 0) | tonumber)' > "$WORK/outside.json"
jq -R -s 'split("\n") | map(select(length > 0) | tonumber)' "$WORK/answered.txt" > "$WORK/answered.json"

jq -n -r \
  --slurpfile open "$WORK/open.json" \
  --slurpfile recent "$WORK/recent.json" \
  --slurpfile milestones "$WORK/milestones.json" \
  --slurpfile outside "$WORK/outside.json" \
  --slurpfile answered "$WORK/answered.json" \
  --arg label "$LABEL" --arg week "$WEEK_START" --arg since "$SINCE" \
  --argjson now "$NOW_EPOCH" --argjson cap "$P0_CAP" \
  --argjson stale "$STALE_DAYS" --argjson listcap "$LIST_CAP" '
  def safe: gsub("@"; "&#64;") | gsub("\r|\n"; " ");
  def item: "- #\(.number) \(.title | safe)";
  def capped($xs; f): ($xs[:$listcap] | map(f)) +
    (if ($xs | length) > $listcap then ["- and \(($xs | length) - $listcap) more"] else [] end);
  def age_days: (($now - (.created_at | fromdateiso8601)) / 86400 | floor);
  def report: map(select((.labels | index($label)) | not));

  ($open[0] | report) as $o
  | ($recent[0] | report) as $r
  | ($r | map(select(.created_at >= $since)) | length) as $opened
  | ($r | map(select(.closed_at != null and .closed_at >= $since)) | length) as $closed
  | ($o | map(select(any(.labels[]; startswith("priority:")) | not)) | sort_by(.number)) as $nopri
  | ($o | map(select(.labels | index("priority:p0"))) | sort_by(.number)) as $p0
  | ($o | map(select((.number | IN($outside[0][])) and ((.number | IN($answered[0][])) | not)))
        | sort_by(.created_at)) as $unanswered
  | ($unanswered | map(select(age_days > $stale))) as $waiting
  | ($p0 | length) as $p0n
  | [
      "<!-- triage-report: \($week) -->",
      "## Triage report: week of \($week)",
      "",
      "Generated \($now | strftime("%Y-%m-%d %H:%M")) UTC by `.github/workflows/triage-report.yml`. Pull requests and `\($label)` issues are not counted. The last 7 days start at \($since).",
      "",
      "| Measure | Count |",
      "|---|---|",
      "| Issues opened in the last 7 days | \($opened) |",
      "| Issues closed in the last 7 days | \($closed) |",
      "| Open issues | \($o | length) |",
      "| Open issues without a `priority:*` label | \($nopri | length) |",
      "| Outside-user issues with no org-member comment | \($unanswered | length) (\($waiting | length) older than \($stale) days) |",
      "| Open `priority:p0` issues | \($p0n) of a cap of \($cap)\(if $p0n > $cap then ", over the cap" else "" end) |",
      "",
      "### Open issues per open milestone",
      "",
      "| Milestone | Open issues |",
      "|---|---|"
    ]
    + ($milestones[0] | sort | map(. as $m | "| \($m | safe) | \($o | map(select(.milestone == $m)) | length) |"))
    + ["| (no milestone) | \($o | map(select(.milestone == null)) | length) |"]
    + ["", "### Open `priority:p0` issues", ""]
    + (if $p0n == 0 then ["None."] else ($p0 | map(item)) end)
    + ["", "### Outside-user issues waiting more than \($stale) days for an org-member comment", ""]
    + (if ($waiting | length) == 0 then ["None."]
       else capped($waiting; "\(item) (`\(.author)`, opened \(.created_at[:10]), \(age_days) days)") end)
    + ["", "### Open issues without a priority", ""]
    + (if ($nopri | length) == 0 then ["None."] else capped($nopri; item) end)
  | join("\n")' > "$WORK/body.md"

if [[ "$MODE" == render ]]; then
  cat "$WORK/body.md"
  exit 0
fi

if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  cat "$WORK/body.md" >> "$GITHUB_STEP_SUMMARY"
fi

if ! gh api "repos/$REPO/labels/$LABEL" > /dev/null 2>&1; then
  gh label create "$LABEL" -R "$REPO" --color 0E8A16 \
    --description "Weekly triage report from triage-report.yml"
fi

fetch "repos/$REPO/issues?state=open&labels=$LABEL&per_page=100" \
  '.[] | select(.pull_request | not) | "\(.number)\t\(.title)"' "$WORK/reports.tsv"

current=""
while IFS=$'\t' read -r number title; do
  if [[ "$title" == "$TITLE" && -z "$current" ]]; then
    current="$number"
  fi
done < "$WORK/reports.tsv"

if [[ -n "$current" ]]; then
  gh issue edit "$current" -R "$REPO" --body-file "$WORK/body.md" > /dev/null
  echo "Updated #$current: $TITLE"
else
  url="$(gh issue create -R "$REPO" --title "$TITLE" --label "$LABEL" --body-file "$WORK/body.md")"
  current="${url##*/}"
  [[ "$current" =~ ^[0-9]+$ ]] || { echo "could not read the new issue number from '$url'" >&2; exit 1; }
  echo "Created #$current: $TITLE"
fi

while IFS=$'\t' read -r number _; do
  [[ "$number" == "$current" ]] && continue
  gh issue close "$number" -R "$REPO" --reason completed --comment "Superseded by #$current." > /dev/null
  echo "Closed #$number (superseded by #$current)"
done < "$WORK/reports.tsv"
