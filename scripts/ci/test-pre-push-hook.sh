#!/usr/bin/env bash
# Self-test for .githooks/pre-push (#5182).
#
# The hook ran plain `cargo test` and claimed to need no database, so it could
# not pass on a clean checkout and every push had to bypass it. CI does not run
# the hook, so nothing noticed. Each case below runs the real hook (and the
# real scripts/dev/t) against a stub `cargo` and asserts what it ran and how it
# exited: by default it needs cargo and python3, checks the library plus the
# shards the pushed commits touch (#6738), and the opt-in test run uses CI's
# runner on the touched tests and says what is missing rather than failing on
# tests that have nothing to do with the change.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
HOOK="$ROOT/.githooks/pre-push"

pass=0
fail=0

ok() {
  echo "  ok   $1"
  pass=$((pass + 1))
}

ko() {
  echo "  FAIL $1"
  fail=$((fail + 1))
}

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

mkdir "$tmp/stub" "$tmp/empty" "$tmp/lsrc"
printf 'pub fn f() {}\n' >"$tmp/lsrc/lib.rs"
printf '{"files": {}, "pending": {}}\n' >"$tmp/lbase.json"
cat >"$tmp/stub/cargo" <<'EOF'
#!/bin/sh
echo "$* | offline=${SQLX_OFFLINE:-} require_db=${AK_TESTS_REQUIRE_DB:-} jwt=${JWT_SECRET:-}" >>"$STUB_LOG"
case "$1" in
  check) exit "${STUB_CHECK_RC:-0}" ;;
  nextest)
    if [ "$2" = "--version" ]; then
      exit "${STUB_NEXTEST_VERSION_RC:-0}"
    fi
    exit "${STUB_NEXTEST_RC:-0}"
    ;;
esac
echo "stub cargo: the hook must not run 'cargo $1'" >&2
exit 99
EOF
chmod +x "$tmp/stub/cargo"

log="$tmp/cargo.log"
out="$tmp/output"

# What a push sends on stdin: "<local ref> <local sha> <remote ref> <remote
# sha>". `same` pushes nothing new. `touch` pushes one synthetic commit on top
# of HEAD that edits services/fd_limit.rs (a services-2 test module, #6738):
# an unreachable object written to this repo's object store, never a ref.
head_sha="$(git -C "$ROOT" rev-parse HEAD)"
blob="$( { git -C "$ROOT" show HEAD:backend/src/services/fd_limit.rs; echo "// pre-push self-test"; } \
  | git -C "$ROOT" hash-object -w --stdin)"
GIT_INDEX_FILE="$tmp/index" git -C "$ROOT" read-tree HEAD
GIT_INDEX_FILE="$tmp/index" git -C "$ROOT" update-index --cacheinfo "100644,$blob,backend/src/services/fd_limit.rs"
tree="$(GIT_INDEX_FILE="$tmp/index" git -C "$ROOT" write-tree)"
touch_sha="$(git -C "$ROOT" -c user.name=t -c user.email=t@t commit-tree "$tree" -p HEAD -m "pre-push self-test")"
printf 'refs/heads/x %s refs/heads/x %s\n' "$head_sha" "$head_sha" >"$tmp/same"
printf 'refs/heads/x %s refs/heads/x %s\n' "$touch_sha" "$head_sha" >"$tmp/touch"
# A rebased push: the remote tip is not an ancestor of what is pushed.
other_sha="$(git -C "$ROOT" -c user.name=t -c user.email=t@t commit-tree "$tree" -m "pre-push self-test: an unrelated remote tip")"
printf 'refs/heads/x %s refs/heads/x %s\n' "$touch_sha" "$other_sha" >"$tmp/rebased"

run_hook() { # <stdin file> <VAR=value>... ; sets $status
  local input="$1"
  shift
  : >"$log"
  status=0
  # The ratchet is the real script on a one-file tree: the hook only has to
  # run it, and test-layering.sh covers what it counts (#6743 round 3: the
  # full-tree scan made this self-test take 110 s).
  (cd "$ROOT" && env -u AK_PRE_PUSH_TESTS -u DATABASE_URL -u JWT_SECRET -u AK_TESTS_REQUIRE_DB -u SQLX_OFFLINE \
    AK_LAYERING_SRC="$tmp/lsrc" AK_LAYERING_BASELINE="$tmp/lbase.json" \
    STUB_LOG="$log" PATH="$tmp/stub:$PATH" "$@" sh "$HOOK" <"$input" >"$out" 2>&1) || status=$?
}

expect() { # <label> <expected-status> <expected-cargo-subcommand-count>
  local label="$1" want_status="$2" want_runs="$3" runs
  runs="$(grep -cv -- '--version' "$log" || true)"
  if [ "$status" -eq "$want_status" ] && [ "$runs" -eq "$want_runs" ]; then
    ok "$label"
  else
    ko "$label: exit $status (want $want_status), $runs cargo runs (want $want_runs)"
    cat "$log" "$out"
  fi
}

mentions() { # <label> <file> <fixed-string>
  if grep -qF -- "$3" "$2"; then
    ok "$1"
  else
    ko "$1: no '$3' in $2"
    cat "$2"
  fi
}

absent() { # <label> <file> <fixed-string>
  if grep -qF -- "$3" "$2"; then
    ko "$1: '$3' in $2"
    cat "$2"
  else
    ok "$1"
  fi
}

echo "pre-push hook self-test"

# The clean checkout: cargo and python3, nothing else.
run_hook "$tmp/same"
expect "a push with no new commits checks the library only" 0 1
mentions "default run checks the library and bins offline" "$log" \
  "check -p artifact-keeper-backend --lib --bins | offline=true"
absent "default run no longer checks every shard's tests at once" "$log" "--all-targets"
mentions "default run says the tests were not run" "$out" "unit tests not run here"

run_hook "$tmp/touch"
expect "a pushed services-2 edit checks the library only by default" 0 1
absent "the touched shard's tests are not compile-checked by default (16-19 GiB)" "$log" \
  "--profile test"

run_hook "$tmp/rebased"
if grep -qF -- "--base $other_sha" "$out"; then
  ko "a rebased push must not diff from the old remote tip"; cat "$out"
else
  ok "a rebased push diffs from where the branch leaves main, not the old remote tip"
fi

run_hook "$tmp/touch" STUB_CHECK_RC=1
expect "a compile error blocks the push" 1 1
mentions "a failed check says so" "$out" "pre-push checks failed"

# No cargo at all: not this hook's call to make.
: >"$log"
status=0
env -u AK_PRE_PUSH_TESTS PATH="$tmp/empty" /bin/sh "$HOOK" </dev/null >"$out" 2>&1 || status=$?
expect "no cargo skips the checks" 0 0

# The opt-in run stops on what is missing, before spending a test build.
run_hook "$tmp/touch" AK_PRE_PUSH_TESTS=1 STUB_NEXTEST_VERSION_RC=101 DATABASE_URL=postgresql://h/db
expect "opt-in without nextest fails before testing" 1 1
mentions "opt-in without nextest says how to install it" "$out" "cargo install cargo-nextest"

run_hook "$tmp/touch" AK_PRE_PUSH_TESTS=1
expect "opt-in without a database fails before testing" 1 1
mentions "opt-in without a database says how to get one" "$out" "./scripts/dev.sh start"

# The opt-in run itself: the touched tests only, with CI's runner.
run_hook "$tmp/touch" AK_PRE_PUSH_TESTS=1 DATABASE_URL=postgresql://h/db
expect "opt-in with its setup passes" 0 3
mentions "opt-in runs the touched tests with CI's runner and fails on an unreachable database" "$log" \
  "nextest run -p artifact-keeper-backend --lib --features test-shard-services-2 -E test(/^services::fd_limit::tests::/) | offline=true require_db=1 jwt=pre-push-hook"

run_hook "$tmp/touch" AK_PRE_PUSH_TESTS=1 DATABASE_URL=postgresql://h/db JWT_SECRET=mine
mentions "opt-in keeps the caller's JWT_SECRET" "$log" "jwt=mine"

run_hook "$tmp/touch" AK_PRE_PUSH_TESTS=1 DATABASE_URL=postgresql://h/db STUB_NEXTEST_RC=100
expect "a failing test blocks the push" 1 3
mentions "a failing test says so" "$out" "Unit tests failed"

# The runner has to stay the one CI uses, and the docs have to say what the
# hook needs (the other half of #5182).
mentions "CI still runs the hook's runner" "$ROOT/.github/workflows/ci.yml" \
  "cargo nextest run --workspace --lib"
mentions "CONTRIBUTING documents the opt-in" "$ROOT/CONTRIBUTING.md" "AK_PRE_PUSH_TESTS=1"
for doc in CONTRIBUTING.md TESTING.md scripts/setup-hooks.sh .githooks/pre-commit; do
  if grep -nE 'cargo test --workspace|[Nn]o database need' "$ROOT/$doc"; then
    ko "$doc must not name the old hook command or say no database is needed"
  else
    ok "$doc matches what the hook needs"
  fi
done

echo "pre-push hook self-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
