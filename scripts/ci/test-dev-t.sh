#!/usr/bin/env bash
# Self-test for scripts/dev/t, the local test loop (#6738).
#
# dev/t maps changed files to the CI test shard that owns their tests. The
# silent failure is a wrong map: a test run that picks no tests, or the wrong
# shard, still exits 0, and the contributor pushes believing the change was
# tested. Each case runs `--print` against the real tree (no cargo) and
# asserts the shard, the filter and the target dir. ~2s.
# shellcheck disable=SC2015 # `ok` and `ko` never fail
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
T="$ROOT/scripts/dev/t"

pass=0
fail=0
out="$(mktemp)"
trap 'rm -f "$out"' EXIT

ok() { echo "  ok   $1"; pass=$((pass + 1)); }
ko() { echo "  FAIL $1"; fail=$((fail + 1)); }

run() { # <args>... ; output in $out, status in $status
  status=0
  (cd "$ROOT" && env -u DATABASE_URL python3 "$T" --print "$@") >"$out" 2>&1 || status=$?
}

has() { # <label> <fixed string>
  if grep -qF -- "$2" "$out"; then ok "$1"; else ko "$1: no '$2'"; cat "$out"; fi
}

lacks() { # <label> <fixed string>
  if grep -qF -- "$2" "$out"; then ko "$1: '$2' present"; cat "$out"; else ok "$1"; fi
}

echo "scripts/dev/t self-test"

# Every run compile-checks the library and the bins first, in the default
# target dir (shared with an editor's cargo check).
run --base HEAD --head HEAD
has "no changes: only the library compile check" "t: cargo check -p artifact-keeper-backend --lib --bins"
lacks "no changes: no test run" "nextest"

# A file's own test module, in the shard its gate names (fd_limit.rs is gated
# to services-2 although its file would map to services-1).
run backend/src/services/fd_limit.rs
has "own test module, in its gated shard, own target dir" \
  "CARGO_TARGET_DIR=target/t/services-2 cargo nextest run -p artifact-keeper-backend --lib --features test-shard-services-2 -E 'test(/^services::fd_limit::tests::/)'"
has "warns that DB tests skip without DATABASE_URL" "DATABASE_URL is not set"

# main.rs: the bin-target tests, built with BIN_SHARD's feature like CI's bins leg.
run backend/src/main.rs
has "main.rs runs the bin-target tests" \
  "CARGO_TARGET_DIR=target/t/bins cargo nextest run -p artifact-keeper-backend --bins --features test-shard-router"

# An out-of-line test file maps to its own module only, not its siblings.
run backend/src/api/handlers/gitlfs_download_auth_tests.rs
has "out-of-line test file runs its module, in the router shard" \
  "--features test-shard-router -E 'test(/^api::handlers::gitlfs_download_auth_tests::/)'"

# A production file without tests: the test modules that use it by path.
run backend/src/models/curation.rs
has "file without tests: users found" "no tests of its own; running the"
has "file without tests: a user's shard runs" "test(/^services::curation_service::tests::/)"

# An integration target.
run backend/tests/grpc_sbom_tests.rs
has "integration target runs by name" \
  "CARGO_TARGET_DIR=target/t/integration cargo nextest run -p artifact-keeper-backend --test grpc_sbom_tests"
lacks "integration target: no --run-ignored without a database" "--run-ignored"

# A whole shard, with the filter CI's leg uses.
run --shard handlers-1
has "--shard runs the whole shard with CI's filter" \
  "CARGO_TARGET_DIR=target/t/handlers-1 cargo nextest run -p artifact-keeper-backend --lib --features test-shard-handlers-1 -E"

run --shard nope
if [ "$status" -ne 0 ] && grep -qF "unknown shard 'nope'" "$out"; then
  ok "--shard refuses an unknown shard"
else
  ko "--shard nope: exit $status"; cat "$out"
fi

# --check (the pre-push hook) compiles the touched shard's tests, runs nothing.
run --check backend/src/services/fd_limit.rs
has "--check checks the shard in test mode" \
  "CARGO_TARGET_DIR=target/t/services-2 cargo check -p artifact-keeper-backend --lib --profile test --features test-shard-services-2"
lacks "--check runs no tests" "nextest"

# --check --lib-only (the pre-push hook's default): no shard test checks.
run --check --lib-only backend/src/services/fd_limit.rs
lacks "--lib-only checks no shard's tests" "--profile test"
has "--lib-only still checks the library" "cargo check -p artifact-keeper-backend --lib --bins"

# The crate root: compile check only, not every test that names crate::.
run backend/src/lib.rs
has "lib.rs is a compile check only" "the crate root; compile check only"
lacks "lib.rs runs no tests" "nextest"

# --check runs the layering ratchet first (#6740).
run --check backend/src/services/fd_limit.rs
has "--check runs the layering ratchet" "scripts/ci/layering.py check"

# Incremental only through the profile variables: sccache refuses every
# rustc call once CARGO_INCREMENTAL is set, and passes the profile's flag.
status=0
(cd "$ROOT" && env -u SCCACHE_ALLOW_INCREMENTAL -u CARGO_INCREMENTAL -u CARGO_PROFILE_DEV_INCREMENTAL \
  -u CARGO_PROFILE_TEST_INCREMENTAL RUSTC_WRAPPER=sccache \
  python3 -c 'import os, runpy, sys
sys.argv = ["t", "--print", "backend/src/error.rs"]
try:
    runpy.run_path("scripts/dev/t", run_name="__main__")
except SystemExit:
    pass
print("VARS=" + ",".join(sorted(k + "=" + v for k, v in os.environ.items() if "INCREMENTAL" in k)))') >"$out" 2>&1 || status=$?
has "incremental through the profile variables, never CARGO_INCREMENTAL" \
  "VARS=CARGO_PROFILE_DEV_INCREMENTAL=true,CARGO_PROFILE_TEST_INCREMENTAL=true"

status=0
(cd "$ROOT" && CARGO_INCREMENTAL=0 python3 "$T" --print backend/src/error.rs) >"$out" 2>&1 || status=$?
has "an inherited CARGO_INCREMENTAL=0 is called out" "CARGO_INCREMENTAL=0 in your environment turns incremental off"

# A git failure stops the run; it never reads as "no changed files".
run --base no-such-ref-6743
if [ "$status" -ne 0 ] && grep -qF "t: git diff" "$out"; then
  ok "a git error fails loudly"
else
  ko "git error: exit $status"; cat "$out"
fi

# A plan wider than two shard builds is refused without --force.
run backend/src/services/fd_limit.rs backend/src/api/handlers/alpine.rs backend/src/api/handlers/npm.rs
if [ "$status" -ne 0 ] && grep -qF "3 shard builds planned" "$out"; then
  ok "more than two shard builds are refused"
else
  ko "wide plan: exit $status"; cat "$out"
fi
run --force backend/src/services/fd_limit.rs backend/src/api/handlers/alpine.rs backend/src/api/handlers/npm.rs
[ "$status" = 0 ] && ok "--force runs a wide plan" || { ko "--force: exit $status"; cat "$out"; }

# Arguments after -- reach nextest.
run backend/src/error.rs -- --no-capture
has "args after -- reach nextest" "test(/^error::tests::/)' --no-capture"

echo "scripts/dev/t self-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
