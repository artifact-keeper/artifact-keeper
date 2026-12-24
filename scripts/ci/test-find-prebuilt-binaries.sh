#!/usr/bin/env bash
# Offline self-test of find-prebuilt-binaries.sh (#6174). `gh` is a stub.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
SCRIPT="${HERE}/find-prebuilt-binaries.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin"
cat > "$WORK/bin/gh" <<'STUB'
#!/usr/bin/env bash
echo "$*" >> "$W/calls"
case "$*" in
  *"/runs?event="*)
    [ ! -e "$W/runs-fail" ] || { echo "HTTP 502" >&2; exit 1; }
    # runs.2, when present, answers every call after the first.
    if [ -e "$W/seen" ] && [ -e "$W/runs.2" ]; then cat "$W/runs.2"; else touch "$W/seen"; cat "$W/runs"; fi ;;
  *"/artifacts?"*) [ ! -e "$W/artifacts-fail" ] || exit 1; cat "$W/artifacts" ;;
  *"/git/ref/heads/"*) cat "$W/tip" ;;
  "workflow run "*)
    if [ -s "$W/dispatch-errors" ]; then
      head -n1 "$W/dispatch-errors" >&2; sed -i.bak 1d "$W/dispatch-errors"; exit 1
    fi ;;
  "run download "*)
    while [ $# -gt 0 ]; do case "$1" in --name) n="$2"; shift ;; --dir) d="$2"; shift ;; esac; shift; done
    mkdir -p "$d"; echo "bytes of $n" > "$d/$n.tar.gz"
    (cd "$d" && sha256sum "$n.tar.gz" > "$n.tar.gz.sha256")
    [ ! -e "$W/corrupt" ] || echo tampered > "$d/$n.tar.gz" ;;
  *) echo "stub gh: unexpected: $*" >&2; exit 99 ;;
esac
STUB
chmod +x "$WORK/bin/gh"
export PATH="$WORK/bin:$PATH" GITHUB_REPOSITORY=o/r POLL_SECONDS=0 BACKOFF_SECONDS="0 0" BRANCH=release/1.13.x
export SHA=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
OTHER=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
ALL='["artifact-keeper-linux-amd64","artifact-keeper-linux-arm64","artifact-keeper-darwin-amd64","artifact-keeper-darwin-arm64","artifact-keeper-windows-amd64"]'
fails=0

reset() {
  export W="$WORK/world"; rm -rf "$W"; mkdir -p "$W"
  echo '{"workflow_runs":[]}' > "$W/runs"; echo "$SHA" > "$W/tip"; artifacts "$ALL"
}
run_json() { # id status conclusion [sha] [event] [repo] [path] [created]
  jq -nc --argjson id "$1" --arg s "$2" --arg c "$3" --arg sha "${4:-$SHA}" --arg e "${5:-workflow_dispatch}" \
    --arg r "${6:-o/r}" --arg p "${7:-.github/workflows/release-binaries.yml}" --arg at "${8:-2026-01-01T00:00:00Z}" \
    '{id:$id,status:$s,conclusion:(if $c=="" then null else $c end),head_sha:$sha,event:$e,head_repository:{full_name:$r},path:$p,created_at:$at}'
}
runs() { local f="$1"; shift; printf '%s\n' "$@" | jq -sc '{workflow_runs:.}' > "$W/$f"; }
artifacts() { jq -nc --argjson n "$1" --argjson x "${2:-false}" '{artifacts:($n|map({name:.,expired:$x,size_in_bytes:9}))}' > "$W/artifacts"; }
expect() { # name, exit code, then text the output must have ('!text' = must not)
  local name="$1" want="$2" out rc=0 t ok=1; shift 2
  out="$(bash "$SCRIPT" "${CMD[@]}" 2>&1)" || rc=$?
  [ "$rc" = "$want" ] || ok=0
  for t in "$@"; do
    if [ "${t#!}" != "$t" ]; then ! grep -qF -- "${t#!}" <<<"$out" || ok=0; else grep -qF -- "$t" <<<"$out" || ok=0; fi
  done
  if [ "$ok" = 1 ]; then echo "  ok   $name"; else fails=$((fails + 1)); echo "  FAIL $name (exit $rc)"; sed 's/^/       /' <<<"$out"; fi
}
called() { if grep -qF -- "$2" "$W/calls"; then [ "$3" = yes ]; else [ "$3" = no ]; fi && echo "  ok   $1" || { fails=$((fails + 1)); echo "  FAIL $1"; }; }

CMD=(find)
reset; expect "no early run: everything is built on the tag" 0 'reuse=[]' "missing=$ALL"
reset; runs runs "$(run_json 7 completed success)"; expect "a finished run is reused whole" 0 run_id=7 "reuse=$ALL" 'missing=[]'
reset; runs runs "$(run_json 7 completed failure)"; artifacts '["artifact-keeper-linux-amd64","artifact-keeper-darwin-arm64","something-else"]'
expect "a failed leg is built here, the rest is reused" 0 'reuse=["artifact-keeper-linux-amd64","artifact-keeper-darwin-arm64"]' 'missing=["artifact-keeper-linux-arm64","artifact-keeper-darwin-amd64","artifact-keeper-windows-amd64"]'
reset; runs runs "$(run_json 7 in_progress '')"; runs runs.2 "$(run_json 7 completed success)"; expect "a run in progress is waited for" 0 'run 7 is in_progress' 'missing=[]'
reset; runs runs "$(run_json 7 in_progress '')"; artifacts '["artifact-keeper-linux-amd64"]'
WAIT_SECONDS=0 expect "a run that never ends is not waited for forever" 0 'Early build still running' 'reuse=["artifact-keeper-linux-amd64"]'
reset; runs runs "$(run_json 7 completed success)"; artifacts "$ALL" true; expect "expired artifacts are rebuilt" 0 'reuse=[]' "missing=$ALL"
reset; runs runs "$(run_json 7 completed success "$OTHER")"; expect "another commit's run is not used" 0 'reuse=[]' '!run_id=7'
reset; runs runs "$(run_json 7 completed success "$SHA" pull_request)"; expect "a run of another event is not used" 0 'reuse=[]' '!run_id=7'
reset; runs runs "$(run_json 7 completed success "$SHA" workflow_dispatch evil/r)"; expect "a fork's run is not used" 0 'reuse=[]' '!run_id=7'
reset; runs runs "$(run_json 7 completed success "$SHA" workflow_dispatch o/r .github/workflows/x.yml)"; expect "another workflow's run is not used" 0 'reuse=[]' '!run_id=7'
reset; runs runs "$(run_json 9 completed success "$SHA" workflow_dispatch o/r .github/workflows/release-binaries.yml 2026-01-02T00:00:00Z)" "$(run_json 7 completed failure)"; expect "the newest run wins" 0 run_id=9
reset; touch "$W/runs-fail"; expect "a failing API means build here" 0 'reuse=[]' "missing=$ALL"
reset; runs runs "$(run_json 7 completed success)"; touch "$W/artifacts-fail"; expect "an unreadable artifact list means build here" 0 'reuse=[]' "missing=$ALL"
reset; SHA=main expect "a branch name is refused" 2 'full commit sha'

CMD=(dispatch)
reset; expect "a new candidate starts the build" 0 "Building the binaries of $SHA"; called "on the commit's branch" "workflow run release-binaries.yml --repo o/r --ref release/1.13.x" yes
reset; runs runs "$(run_json 7 in_progress '')"; expect "a running build is not started twice" 0 'Run 7 already'; called "no second dispatch" "workflow run" no
reset; runs runs "$(run_json 7 completed failure)"; expect "a failed build is started again" 0 'Building the binaries'
reset; echo "$OTHER" > "$W/tip"; expect "a branch that moved on is not built" 0 'would build the wrong commit'; called "no dispatch of the wrong commit" "workflow run" no
reset; printf 'HTTP 502\n' > "$W/dispatch-errors"; expect "a 502 is retried" 0 'Building the binaries'
reset; printf 'HTTP 502\nHTTP 502\nHTTP 502\n' > "$W/dispatch-errors"; expect "a lasting 502 only warns" 0 '::warning' 'HTTP 502, attempt 3'
reset; printf 'HTTP 404\n' > "$W/dispatch-errors"; expect "a line without the workflow only warns, at once" 0 '::warning' 'HTTP 404, attempt 1'

CMD=(download "$WORK/out")
reset; RUN_ID=7 REUSE='["artifact-keeper-linux-amd64"]' expect "a reused binary is fetched and checked" 0 'artifact-keeper-linux-amd64.tar.gz: OK'
reset; touch "$W/corrupt"; RUN_ID=7 REUSE='["artifact-keeper-linux-amd64"]' expect "a wrong checksum stops the release" 1 'FAILED'
reset; RUN_ID=7 REUSE='["../../etc"]' expect "a name that is not ours is refused" 5 'not a list of our binaries'
reset; RUN_ID='' REUSE='[]' expect "no run id is refused" 2 'RUN_ID must be a run id'

echo "names agree with release-binaries.yml and release.yml"
want="$(jq -r '.[]' <<<"$ALL" | sort)"
wf="${HERE}/../../.github/workflows"
[ "$(grep -oE '\{"name": "[^"]+"' "$wf/release-binaries.yml" | cut -d'"' -f4 | sort)" = "$want" ] || { echo "  FAIL release-binaries.yml TARGETS"; fails=$((fails + 1)); }
[ "$(sed -n '/EXPECT_NAMES: |/,/run: |/p' "$wf/release.yml" | grep -oE 'artifact-keeper-[a-z0-9-]+' | sort)" = "$want" ] || { echo "  FAIL release.yml EXPECT_NAMES"; fails=$((fails + 1)); }
[ "$fails" = 0 ] || { echo "$fails failed"; exit 1; }
echo "all passed"
