#!/usr/bin/env bash
# Self-test for scripts/ci/layering.py, the layering ratchet (#6740).
#
# The ratchet is only worth having if it cannot be fooled in the easy
# directions: a grouped `use crate::{api::x}`, a reference hidden from it by
# a test module that is not one, or one counted that only appears in a test,
# a comment or a string. Each case runs against a throwaway src tree; ~1s.
# shellcheck disable=SC2015 # `ok` and `ko` never fail
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
L="$HERE/layering.py"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
pass=0
fail=0
ok() { echo "  ok   $1"; pass=$((pass + 1)); }
ko() { echo "  FAIL $1"; fail=$((fail + 1)); }

src="$tmp/src"
mkdir -p "$src/services" "$src/api"
cat >"$src/services/a.rs" <<'RS'
use crate::api::AppState;
use crate::{api::handlers::x, models::Repo};
use crate::models::Other;
// crate::api::in_a_comment
const S: &str = "crate::api::in_a_string";

#[cfg(test)]
use crate::api::only_for_tests;

pub fn f() {
    crate::api::helper();
}

#[cfg(test)]
mod tests {
    use crate::api::handlers::test_db_helpers;
}
RS
printf 'pub fn g() { crate::services::a::f(); }\n' >"$src/api/b.rs"

run() { # <subcommand>
  status=0
  AK_LAYERING_SRC="$src" AK_LAYERING_BASELINE="$tmp/baseline.json" python3 "$L" "$1" >"$tmp/out" 2>&1 || status=$?
}

echo "layering.py self-test"
run write
python3 - "$tmp/baseline.json" <<'PY' && ok "counts production references only: 3 (use, grouped use, path), none from tests, comments, strings, or downward" || { ko "baseline counts"; cat "$tmp/baseline.json"; }
import json, sys
assert json.load(open(sys.argv[1]))["files"] == {"services/a.rs": {"api": 3}}, open(sys.argv[1]).read()
PY

run check
[ "$status" = 0 ] && ok "an unchanged tree passes" || { ko "unchanged: exit $status"; cat "$tmp/out"; }

printf 'pub fn h() { crate::api::more(); }\n' >>"$src/services/a.rs"
run check
[ "$status" = 1 ] && grep -qF "references crate::api 4 times in production code (lines 1, 2, 11, 18), 3 in the baseline" "$tmp/out" \
  && ok "one more upward reference fails, naming the lines" || { ko "increase: exit $status"; cat "$tmp/out"; }

printf 'pub fn k() { crate::api::x(); }\n' >"$src/services/c.rs"
run check
grep -qF "backend/src/services/c.rs references crate::api 1 times" "$tmp/out" \
  && ok "a new file with an upward reference fails" || { ko "new file"; cat "$tmp/out"; }
rm "$src/services/c.rs"

sed -i.bak '/crate::api::more/d; /^use crate::api::AppState;$/d' "$src/services/a.rs"
run check
[ "$status" = 0 ] && grep -q "::notice title=Layering ratchet can tighten" "$tmp/out" \
  && ok "fewer references pass, with a notice to tighten the baseline" || { ko "decrease: exit $status"; cat "$tmp/out"; }

# The repository itself is at its baseline.
status=0; python3 "$L" check >"$tmp/out" 2>&1 || status=$?
[ "$status" = 0 ] && ok "this repository passes its own baseline" || { ko "repo"; cat "$tmp/out"; }

echo "layering.py self-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
