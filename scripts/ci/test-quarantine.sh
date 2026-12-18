#!/usr/bin/env bash
# Self-test for scripts/ci/quarantine.py, the flaky-test quarantine (#6172).
#
# A quarantine that accepts anything becomes the place tests go to be
# forgotten, and a filter that excludes the wrong tests silently drops them
# from the blocking run. Each case writes a throwaway quarantine file and
# source tree; ~1s.
# shellcheck disable=SC2015 # `ok` and `ko` never fail
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
Q="$HERE/quarantine.py"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
pass=0
fail=0
ok() { echo "  ok   $1"; pass=$((pass + 1)); }
ko() { echo "  FAIL $1"; fail=$((fail + 1)); }

mkdir -p "$tmp/backend/src/services" "$tmp/backend/tests"
printf '#[test]\nfn flaky_one() {}\n#[tokio::test]\nasync fn flaky_two() {}\n' >"$tmp/backend/src/services/a.rs"

entry() { # <id> <added> <expires> <renewals> [issue] [owner]
  printf '[[test]]\nid = "%s"\nissue = %s\nowner = "%s"\nadded = %s\nexpires = %s\nrenewals = %s\n\n' \
    "$1" "${5:-123}" "${6:-@artifact-keeper/backend}" "$2" "$3" "$4"
}
run() { # <subcommand> ; reads $tmp/q.toml
  status=0
  AK_QUARANTINE_FILE="$tmp/q.toml" AK_QUARANTINE_TODAY=2026-12-10 AK_QUARANTINE_SRC="$tmp/backend" \
    python3 "$Q" "$1" >"$tmp/out" 2>&1 || status=$?
}
expect() { # <label> <status> <text>
  if [ "$status" = "$2" ] && grep -qF -- "$3" "$tmp/out"; then ok "$1"; else ko "$1: exit $status"; cat "$tmp/out"; fi
}

echo "quarantine.py self-test"

printf 'max_entries = 2\nmax_lifetime_days = 30\nmax_renewals = 2\n' >"$tmp/head"

cat "$tmp/head" >"$tmp/q.toml"
run check; expect "an empty quarantine passes" 0 "0 quarantined test(s)"
run exclude; expect "empty: the blocking run keeps every test" 0 "all()"
run include; expect "empty: the quarantine run runs nothing" 0 "none()"

{ cat "$tmp/head"; entry services::a::flaky_one 2026-12-01 2026-12-20 0; entry services::a::flaky_two 2026-12-01 2026-12-20 1; } >"$tmp/q.toml"
run check; expect "two valid entries pass" 0 "2 quarantined test(s)"
run exclude; expect "exclude names both, exactly" 0 "not (test(=services::a::flaky_one) | test(=services::a::flaky_two))"
run include; expect "include names both, exactly" 0 "test(=services::a::flaky_one) | test(=services::a::flaky_two)"

{ cat "$tmp/head"; entry services::a::flaky_one 2026-11-20 2026-12-05 0; entry services::a::flaky_two 2026-12-01 2026-12-20 0; } >"$tmp/q.toml"
run check; expect "an expired entry warns but never fails on a date" 0 "::warning file=.config/quarantine.toml,title=Test quarantine::entry 1 (services::a::flaky_one): expired on 2026-12-05"
run exclude; expect "an expired entry is blocking again (left out of exclude)" 0 "not (test(=services::a::flaky_two))"

{ cat "$tmp/head"; entry 'services::a::flaky_one) | all(' 2026-12-01 2026-12-20 0; } >"$tmp/q.toml"
run check; expect "a malformed id fails check" 1 "id must be a lib test's nextest name"
run exclude; expect "a malformed id makes exclude exit non-zero" 1 "malformed id"

printf '#[test]\nfn rejects_bad_jwt() {}\n' >"$tmp/backend/src/services/jwt_guard.rs"
{ cat "$tmp/head"; entry services::jwt_guard::rejects_bad_jwt 2026-12-01 2026-12-20 0; } >"$tmp/q.toml"
run check; expect "a security test cannot be quarantined" 1 "a security test"
run exclude; expect "exclude refuses a security test too, so no leg drops it" 1 "is a security test"
for sec in api::handlers::security::tests::x services::encryption::tests::x services::a::rejects_expired_tokens api::handlers::repo_tokens::tests::x services::password_policy::tests::x \
  api::handlers::admin::tests::x services::a::returns_forbidden services::a::rejects_unauthorized_upload \
  services::session_store::tests::x services::a::path_traversal_rejected services::tenant_isolation::tests::x \
  services::a::privilege_escalation_blocked services::a::checks_scopes services::a::enforces_scope \
  services::a::rejects_unauthenticated services::a::login_fails services::a::verify_hmac services::a::tls_required \
  services::a::cert_chain_invalid services::a::xss_escaped services::a::sql_injection services::a::roles_enforced \
  services::a::apikey_rejected services::a::upload_bypass_blocked; do
  { cat "$tmp/head"; entry "$sec" 2026-12-01 2026-12-20 0; } >"$tmp/q.toml"
  run check
  if grep -qF "a security test" "$tmp/out"; then ok "denylist: $sec"; else ko "denylist misses $sec"; cat "$tmp/out"; fi
done
{ cat "$tmp/head"; entry services::a::flaky_one 2026-12-01 2026-12-20 0; } >"$tmp/q.toml"
run check; expect "an ordinary test is not caught by the denylist" 0 "1 quarantined test(s)"

{ cat "$tmp/head"; entry services::b::flaky_one 2026-12-01 2026-12-20 0; } >"$tmp/q.toml"
run check; expect "an id whose module path does not hold the fn fails" 1 "no \`fn flaky_one\` in the backend/src file its module path names"

{ cat "$tmp/head"; entry services::a::flaky_one 2026-11-01 2026-12-20 2; } >"$tmp/q.toml"
run check; expect "renewing past the lifetime counted from 'added' fails" 1 "49 days after it was first quarantined (2026-11-01); the limit is 30"

{ cat "$tmp/head"; entry services::a::flaky_one 2026-12-01 2026-12-20 3; } >"$tmp/q.toml"
run check; expect "more renewals than the cap fails" 1 "renewals 3 over the cap of 2"

{ cat "$tmp/head"; entry services::a::gone 2026-12-01 2026-12-20 0; } >"$tmp/q.toml"
run check; expect "a test that no longer exists fails" 1 "no \`fn gone\`"

{ cat "$tmp/head"; entry services::a::flaky_one 2026-12-01 2026-12-20 0 123 nobody; } >"$tmp/q.toml"
run check; expect "an owner that is not a handle fails" 1 "owner must be a @team or @user handle"

{ cat "$tmp/head"; printf '[[test]]\nid = "services::a::flaky_one"\nadded = 2026-12-01\n'; } >"$tmp/q.toml"
run check; expect "a missing issue, owner, expiry fails" 1 "missing issue, owner, expires, renewals"

{ cat "$tmp/head"; entry services::a::flaky_one 2026-12-01 2026-12-20 0; entry services::a::flaky_two 2026-12-01 2026-12-20 0; entry services::a::flaky_one 2026-12-01 2026-12-20 0; } >"$tmp/q.toml"
run check; expect "more entries than max_entries fails" 1 "more than max_entries = 2"
grep -qF "listed twice" "$tmp/out" && ok "a duplicate entry fails" || { ko "duplicate"; cat "$tmp/out"; }

# `report --base` annotates what a pull request adds or extends, and warns
# when the same change edits backend/src.
r="$tmp/repo"
mkdir -p "$r/.config" "$r/backend/src"
git -C "$r" init -q
git -C "$r" config user.email t@example.com
git -C "$r" config user.name t
git -C "$r" config commit.gpgsign false
{ cat "$tmp/head"; entry services::a::flaky_one 2026-12-01 2026-12-20 0; } >"$r/.config/quarantine.toml"
echo 'fn x() {}' >"$r/backend/src/lib.rs"
git -C "$r" add -A && git -C "$r" commit -qm base
report() {
  status=0
  AK_QUARANTINE_FILE="$r/.config/quarantine.toml" GITHUB_STEP_SUMMARY="$tmp/summary" \
    python3 "$Q" report --base "$1" >"$tmp/out" 2>&1 || status=$?
}
report HEAD; expect "report is quiet when nothing changed" 0 "adds or extends no entry"
{ cat "$tmp/head"; entry services::a::flaky_one 2026-12-01 2026-12-30 1; entry services::a::flaky_two 2026-12-05 2026-12-20 0 456; } >"$r/.config/quarantine.toml"
report HEAD; expect "report annotates a new entry" 0 "::warning file=.config/quarantine.toml,title=Test quarantine::services::a::flaky_two quarantined: issue #456, added 2026-12-05, expires 2026-12-20"
expect "report annotates a renewal" 0 "services::a::flaky_one extended from 2026-12-20: issue #123, added 2026-12-01, expires 2026-12-30, renewals 1"
grep -qF "with a code change" "$tmp/out" && ko "no code change, no code warning" || ok "no code change, no code warning"
grep -qF "| \`services::a::flaky_two\` | quarantined | #456 |" "$tmp/summary" && ok "report writes the step summary" || { ko "summary"; cat "$tmp/summary"; }
{ cat "$tmp/head"; entry services::a::flaky_one 2026-12-01 2026-12-25 0; } >"$r/.config/quarantine.toml"
report HEAD; expect "report annotates a later expires with the same renewals" 0 "services::a::flaky_one extended from 2026-12-20"
{ cat "$tmp/head"; printf '[[test]]\nid = "services::a::x\\n::stop-commands::tok"\nissue = 1\nowner = "o"\nadded = 2026-12-01\nexpires = 2026-12-20\nrenewals = 0\n\n'; } >"$r/.config/quarantine.toml"
report HEAD
if grep -q '^::stop-commands::' "$tmp/out"; then ko "a newline in a field starts a workflow command"; cat "$tmp/out"; else ok "a newline in a field cannot start a workflow command"; fi
grep -qF 'services::a::x%0A::stop-commands::tok' "$tmp/out" && ok "report encodes a newline as %0A" || { ko "newline encoding"; cat "$tmp/out"; }
echo 'fn y() {}' >>"$r/backend/src/lib.rs"
report HEAD; expect "report warns when the change also edits backend/src" 0 "title=Test quarantine with a code change::this change also edits 1 file(s) under backend/src"
git -C "$r" checkout -q -- backend/src/lib.rs
rm "$r/.config/quarantine.toml"; git -C "$r" commit -qam drop
{ cat "$tmp/head"; entry services::a::flaky_one 2026-12-01 2026-12-20 0; } >"$r/.config/quarantine.toml"
report HEAD; expect "a base without the file counts every entry as new" 0 "services::a::flaky_one quarantined"
report no-such-ref; expect "an unknown base warns and passes" 0 "title=Test quarantine changes not checked::no commit no-such-ref"

# The repository's own file is valid.
status=0; python3 "$Q" check >"$tmp/out" 2>&1 || status=$?
[ "$status" = 0 ] && ok "this repository's .config/quarantine.toml passes" || { ko "repo file"; cat "$tmp/out"; }

echo "quarantine.py self-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
