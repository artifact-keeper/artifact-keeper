#!/usr/bin/env bash
#
# The release binaries release-binaries.yml already built for a commit (#6174).
#
#   dispatch            start that build for a candidate (release-candidate.yml)
#   find                which binaries exist, which are missing (release.yml)
#   download <dir>      fetch the ones `find` chose to reuse (release.yml)
#
# A run counts only when it is a workflow_dispatch run of release-binaries.yml,
# in this repository, whose head sha is SHA. It executed the tree of that
# commit, so its output is what a build on the tag would have been. The branch
# it was dispatched on does not matter: the sha names the code.
#
# This is an optimisation and never decides whether a release happens: `find`
# answers "all missing" and `dispatch` only warns when anything goes wrong, and
# release.yml then compiles on the tag as it did before. `download` is strict:
# by then those targets are not being built anywhere else.
#
# Env: GITHUB_REPOSITORY, GH_TOKEN, and
#   SHA                  dispatch, find: the full commit sha
#   BRANCH               dispatch: the branch the commit is on
#   RUN_ID, REUSE        download: outputs of `find`
#   WAIT_SECONDS         find: longest wait for a run in progress (7200)
#   POLL_SECONDS         find: poll interval (60; the self-test sets 0)
#   BACKOFF_SECONDS      dispatch: sleeps between attempts ("10 30 60")
set -euo pipefail

: "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is required}"
WORKFLOW=release-binaries.yml
NAMES='["artifact-keeper-linux-amd64","artifact-keeper-linux-arm64","artifact-keeper-darwin-amd64","artifact-keeper-darwin-arm64","artifact-keeper-windows-amd64"]'

need_sha() {
  if [[ ! "${SHA:-}" =~ ^[0-9a-f]{40}$ ]]; then
    echo "::error::SHA must be a full commit sha, got '${SHA:-}'" >&2
    exit 2
  fi
}

# id, status, conclusion of the newest run of SHA. Every property is checked
# here again rather than trusted to the query string.
newest_run() {
  gh api "repos/${GITHUB_REPOSITORY}/actions/workflows/${WORKFLOW}/runs?event=workflow_dispatch&head_sha=${SHA}&per_page=50" \
    | jq -r --arg sha "$SHA" --arg repo "$GITHUB_REPOSITORY" --arg path ".github/workflows/${WORKFLOW}" '
        [.workflow_runs[]
         | select(.head_sha == $sha and .event == "workflow_dispatch"
                  and .head_repository.full_name == $repo
                  and (.path | split("@")[0]) == $path)]
        | sort_by(.created_at) | last // empty
        | [.id, .status, (.conclusion // "-")] | @tsv'
}

emit() { # <run id> <reuse json> <missing json>
  printf 'run_id=%s\nreuse=%s\nmissing=%s\n' "$1" "$2" "$3" | tee -a "${GITHUB_OUTPUT:-/dev/null}"
}

build_all() {
  echo "::notice title=Building the binaries here::$1"
  emit "" '[]' "$NAMES"
  exit 0
}

cmd_find() {
  need_sha
  local run id status conclusion have reuse missing failures=0
  local deadline=$(( $(date +%s) + ${WAIT_SECONDS:-7200} ))
  while :; do
    if run="$(newest_run)"; then
      failures=0
      [[ -n "$run" ]] || build_all "no ${WORKFLOW} run exists for ${SHA}."
      IFS=$'\t' read -r id status conclusion <<<"$run"
      [[ "$status" != completed ]] || break
      echo "run ${id} is ${status}" >&2
    else
      failures=$((failures + 1))
      [[ "$failures" -lt 5 ]] || build_all "could not list the ${WORKFLOW} runs."
    fi
    if [[ "$(date +%s)" -ge "$deadline" ]]; then
      # What is finished is still usable; the rest is built here.
      [[ -n "${id:-}" ]] || build_all "could not list the ${WORKFLOW} runs."
      echo "::warning title=Early build still running::run ${id} has not finished; building what it has not uploaded."
      break
    fi
    sleep "${POLL_SECONDS:-60}"
  done

  # A leg uploads its artifact as its last step, after the SBOM check, so an
  # artifact that exists comes from a leg that passed.
  have="$(gh api "repos/${GITHUB_REPOSITORY}/actions/runs/${id}/artifacts?per_page=100" \
    | jq -c '[.artifacts[] | select(.expired == false and .size_in_bytes > 0) | .name]')" \
    || build_all "could not list the artifacts of run ${id}."
  reuse="$(jq -cn --argjson all "$NAMES" --argjson have "$have" '[$all[] | select(. as $n | $have | index($n))]')"
  missing="$(jq -cn --argjson all "$NAMES" --argjson have "$have" '$all - $have')"
  echo "run ${id} (${conclusion}): reusing ${reuse}, building ${missing}" >&2
  emit "$id" "$reuse" "$missing"
}

cmd_download() {
  local dir="${1:?usage: download <dir>}" name names
  [[ "${RUN_ID:-}" =~ ^[0-9]+$ ]] || { echo "::error::RUN_ID must be a run id, got '${RUN_ID:-}'"; exit 2; }
  # Only names from our own list ever become a path.
  names="$(jq -r --argjson all "$NAMES" \
    'if type == "array" and (. - $all) == [] then .[] else error("not a list of our binaries: \(.)") end' <<<"${REUSE:?REUSE is required}")"
  for name in $names; do
    gh run download "$RUN_ID" --repo "$GITHUB_REPOSITORY" --name "$name" --dir "${dir}/${name}"
    (cd "${dir}/${name}" && sha256sum --check --strict ./*.sha256)
  done
}

cmd_dispatch() {
  need_sha
  : "${BRANCH:?BRANCH is required}"
  local run id status conclusion tip err code delay attempt=0 backoff
  if run="$(newest_run)" && [[ -n "$run" ]]; then
    IFS=$'\t' read -r id status conclusion <<<"$run"
    if [[ "$status" != completed || "$conclusion" == success ]]; then
      echo "Run ${id} already builds the binaries of ${SHA} (${status}, ${conclusion})."
      exit 0
    fi
  fi
  # A dispatch takes a branch, not a commit, and builds the branch's tip.
  tip="$(gh api "repos/${GITHUB_REPOSITORY}/git/ref/heads/${BRANCH}" --jq .object.sha 2>/dev/null || true)"
  if [[ "$tip" != "$SHA" ]]; then
    echo "::warning title=Binaries not built early::${BRANCH} is at '${tip:-unknown}', not at ${SHA}, and a dispatch would build the wrong commit. The tag run builds them."
    exit 0
  fi
  read -r -a backoff <<<"${BACKOFF_SECONDS-10 30 60}"
  while :; do
    attempt=$((attempt + 1))
    if err="$(gh workflow run "$WORKFLOW" --repo "$GITHUB_REPOSITORY" --ref "$BRANCH" 2>&1)"; then
      echo "Building the binaries of ${SHA} from ${BRANCH}."
      exit 0
    fi
    echo "$err" >&2
    code="$(grep -oE 'HTTP [0-9]{3}' <<<"$err" | head -n1 | cut -c6- || true)"
    # A 4xx (no such workflow on this line, no permission) will not get better.
    if [[ "$code" =~ ^4 && "$code" != 429 ]] || [[ "$attempt" -gt "${#backoff[@]}" ]]; then
      echo "::warning title=Binaries not built early::could not dispatch ${WORKFLOW} on ${BRANCH} (HTTP ${code:-unknown}, attempt ${attempt}). The tag run builds them."
      exit 0
    fi
    delay="${backoff[$((attempt - 1))]}"
    sleep "$delay"
  done
}

case "${1:-}" in
  find) cmd_find ;;
  download) shift; cmd_download "$@" ;;
  dispatch) cmd_dispatch ;;
  *) echo "usage: $0 dispatch|find|download <dir>" >&2; exit 2 ;;
esac
