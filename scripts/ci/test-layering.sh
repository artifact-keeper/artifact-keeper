#!/usr/bin/env bash
# Self-test for scripts/ci/layering.py, the layering ratchet (#6740).
#
# The ratchet is only worth having if it cannot be fooled in the easy
# directions: a grouped `use crate::{api::x}`, a reference hidden by a
# `#[cfg(test)]` item that blanks its neighbours, a reference counted that
# only appears in a test, a comment or a string, a pending allowance that
# leaks to another file, one that turns builds red on a date, a decrease
# left unlocked for a later change to fill back in, or a `write` that raises
# an entry. Each case
# runs against a throwaway src tree; ~2s.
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
const S: &str = "crate::api::in_a_string #[cfg(test)]";

#[cfg(test)]
use crate::api::only_for_tests;

pub struct Holder {
    #[cfg(test)]
    probe: crate::api::TestOnly,
    real: crate::api::Real,
}

#[cfg(test)]
fn test_only_map() -> std::collections::HashMap<String, u32> {
    crate::api::test_map()
}

pub fn f() {
    crate::api::helper();
}

#[cfg(test)]
mod tests {
    use crate::api::handlers::test_db_helpers;
}
RS
printf 'pub fn g() { crate::services::a::f(); }\n' >"$src/api/b.rs"
printf 'pub fn root() { crate::api::b::g(); }\n' >"$src/lib.rs"

run() { # <args...>
  status=0
  AK_LAYERING_SRC="$src" AK_LAYERING_BASELINE="$tmp/baseline.json" AK_LAYERING_TODAY=2026-12-10 \
    python3 "$L" "$@" >"$tmp/out" 2>&1 || status=$?
}
baseline_is() { # <python expression over doc> <label>
  python3 - "$tmp/baseline.json" "$1" <<'PY' && ok "$2" || { ko "$2"; cat "$tmp/baseline.json"; }
import json, sys
doc = json.load(open(sys.argv[1]))
assert eval(sys.argv[2]), json.dumps(doc)
PY
}
pending() { # <file> <count> <expires> -- add a pending entry for PR 42
  python3 - "$tmp/baseline.json" "$1" "$2" "$3" <<'PY'
import json, sys
p, f, c, exp = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
doc = json.load(open(p))
doc["pending"] = {"42": {"covers": [42], "added": "2026-12-01", "expires": exp,
                         "files": {f: {"api": c}}}}
json.dump(doc, open(p, "w"))
PY
}

echo "layering.py self-test"
AK_LAYERING_ALLOW_RAISE=1 run write
baseline_is 'doc["files"] == {"services/a.rs": {"api": 4}}' \
  "counts production references only: 4 (use, grouped use, a field, a path); none from tests, a #[cfg(test)] field or generic fn, comments, strings, downward, or lib.rs"

run check
[ "$status" = 0 ] && ok "an unchanged tree passes" || { ko "unchanged: exit $status"; cat "$tmp/out"; }

printf 'pub fn h() { crate::api::more(); }\n' >>"$src/services/a.rs"
run check
[ "$status" = 1 ] && grep -qF "references crate::api 5 times in production code" "$tmp/out" \
  && grep -qF "Move what it needs down a layer, or pass it in" "$tmp/out" \
  && ok "one more upward reference fails, with the fix first" || { ko "increase: exit $status"; cat "$tmp/out"; }

# A pending entry for this file and target allows exactly its delta ...
pending services/a.rs 1 2027-01-14
run check
[ "$status" = 0 ] && ok "a pending delta for the file and target allows the increase" \
  || { ko "pending allow: exit $status"; cat "$tmp/out"; }

# ... and nowhere else.
printf 'pub fn k() { crate::api::x(); }\n' >"$src/services/c.rs"
run check
[ "$status" = 1 ] && grep -qF "backend/src/services/c.rs references crate::api 1 times" "$tmp/out" \
  && ! grep -qF "services/a.rs references" "$tmp/out" \
  && ok "a pending delta does not leak to another file" || { ko "pending leak: exit $status"; cat "$tmp/out"; }
rm "$src/services/c.rs"

# Past `expires` the delta still counts (main may already carry it): the
# date is advisory and never fails a build, whatever the PRs' state.
pending services/a.rs 1 2026-12-01
run check
[ "$status" = 0 ] && grep -qF "::warning title=Layering ratchet: pending entry past its date::pending entry #42" "$tmp/out" \
  && ok "an expired entry still counts and only warns (state unknown)" || { ko "expired unknown: exit $status"; cat "$tmp/out"; }
AK_LAYERING_PR_STATES='{"42": "OPEN"}' run check
[ "$status" = 0 ] && grep -qF "pending entry past its date" "$tmp/out" \
  && ok "an expired entry whose PRs are all open still counts and warns" || { ko "expired open: exit $status"; cat "$tmp/out"; }

# The covered PR merged: the delta is in main now. Past its date it still
# counts, and the warning says to absorb it with write, not to delete it.
AK_LAYERING_PR_STATES='{"42": "MERGED"}' run check
[ "$status" = 0 ] && grep -qF "#42 merged, so main now carries part of pending entry #42. Run \`python3 scripts/ci/layering.py write\` in a pull request to absorb it" "$tmp/out" \
  && grep -qF "Do not delete the pending entry by hand" "$tmp/out" \
  && ok "merged and expired: exit 0 with the absorb warning" || { ko "merged expired: exit $status"; cat "$tmp/out"; }
sed -i.bak '/crate::api::more/d' "$src/services/a.rs"
# Merged, but the tree does not carry the delta: nothing to absorb, no warning.
AK_LAYERING_PR_STATES='{"42": "MERGED"}' run check
if [ "$status" = 0 ] && ! grep -qF "absorb" "$tmp/out"; then
  ok "a merged PR whose delta the tree does not carry asks for no absorb"
else
  ko "absorb without a carried delta: exit $status"; cat "$tmp/out"
fi
pending services/a.rs 1 2027-01-14

# `write` keeps a pending delta the tree has not absorbed and drops one it has.
run write
baseline_is '"42" in doc["pending"]' "write keeps an unabsorbed pending delta"
printf 'pub fn h() { crate::api::more(); }\n' >>"$src/services/a.rs"
cp "$tmp/baseline.json" "$tmp/old.json"
run write
baseline_is 'doc["pending"] == {} and doc["files"]["services/a.rs"]["api"] == 5' \
  "write drops a pending delta once the main map has absorbed it"

# Partial absorption: a delta of 2 of which the tree carries 1 keeps 1.
cp "$tmp/baseline.json" "$tmp/keep.json"
pending services/a.rs 2 2027-01-14
python3 - "$tmp/baseline.json" <<'PY'
import json, sys
p = sys.argv[1]; doc = json.load(open(p)); doc["files"]["services/a.rs"]["api"] = 4; json.dump(doc, open(p, "w"))
PY
run write
baseline_is 'doc["pending"]["42"]["files"]["services/a.rs"]["api"] == 1 and doc["files"]["services/a.rs"]["api"] == 5' \
  "write keeps only the unabsorbed remainder of a pending delta"
cp "$tmp/keep.json" "$tmp/baseline.json"

# `raises` names every raised count against the base's copy.
run raises "$tmp/old.json"
grep -qF "services/a.rs -> crate::api: 4 -> 5" "$tmp/out" && ok "raises reports a raised count" \
  || { ko "raises"; cat "$tmp/out"; }
run raises "$tmp/baseline.json"
grep -qF "raises no baseline count" "$tmp/out" && ok "raises is quiet when nothing rose" || { ko "raises quiet"; cat "$tmp/out"; }
cp "$tmp/baseline.json" "$tmp/old.json"
pending services/a.rs 2 2027-02-01
run raises "$tmp/old.json"
grep -qF "pending entry #42: absent -> new entry" "$tmp/out" && ok "raises reports a new pending entry" \
  || { ko "raises pending new"; cat "$tmp/out"; }
cp "$tmp/baseline.json" "$tmp/old.json"
python3 - "$tmp/baseline.json" <<'PY'
import json, sys
p = sys.argv[1]; doc = json.load(open(p))
doc["pending"]["42"]["files"]["services/a.rs"]["api"] = 3
doc["pending"]["42"]["expires"] = "2027-03-01"
json.dump(doc, open(p, "w"))
PY
run raises "$tmp/old.json"
grep -qF "services/a.rs -> crate::api: pending #42: 2 -> 3" "$tmp/out" && grep -qF "pending entry #42 expires: 2027-02-01 -> 2027-03-01" "$tmp/out" \
  && ok "raises reports a widened pending delta and a later expiry" || { ko "raises pending widen"; cat "$tmp/out"; }
python3 - "$tmp/baseline.json" <<'PY'
import json, sys
p = sys.argv[1]; doc = json.load(open(p)); doc["pending"] = {}; json.dump(doc, open(p, "w"))
PY

# A decrease fails until `write` locks it in (#6804), so a later change
# cannot add the reference back up to the old number.
sed -i.bak '/crate::api::more/d; /^use crate::api::AppState;$/d' "$src/services/a.rs"
run check
[ "$status" = 1 ] && grep -qF "backend/src/services/a.rs references crate::api 3 times in production code; the baseline still allows 5" "$tmp/out" \
  && grep -qF "run \`python3 scripts/ci/layering.py write\`" "$tmp/out" \
  && ok "fewer references fail, naming write as the fix" || { ko "decrease: exit $status"; cat "$tmp/out"; }
run write
baseline_is 'doc["files"]["services/a.rs"]["api"] == 3' "write lowers the entry to the tree"
run check
[ "$status" = 0 ] && ok "the lowered baseline passes" || { ko "after lowering: exit $status"; cat "$tmp/out"; }

# A file that loses its last upward reference, or is deleted, leaves an
# entry the tree no longer has: check fails, write drops it.
printf 'pub fn k() { crate::api::x(); }\n' >"$src/services/c.rs"
AK_LAYERING_ALLOW_RAISE=1 run write
rm "$src/services/c.rs"
run check
[ "$status" = 1 ] && grep -qF "services/c.rs references crate::api 0 times" "$tmp/out" \
  && ok "an entry for a file without references fails" || { ko "stale entry: exit $status"; cat "$tmp/out"; }
run write
baseline_is '"services/c.rs" not in doc["files"]' "write drops the entry"

# A pending entry's file stays frozen: below its baseline it still passes.
pending services/a.rs 1 2027-01-14
sed -i.bak '/^use crate::models::Other;$/d; /crate::api::helper/d' "$src/services/a.rs"
run check
[ "$status" = 0 ] && ok "a pending entry's file below its baseline passes" \
  || { ko "pending decrease: exit $status"; cat "$tmp/out"; }
run write
python3 - "$tmp/baseline.json" <<'PY'
import json, sys
p = sys.argv[1]; doc = json.load(open(p)); doc["pending"] = {}; json.dump(doc, open(p, "w"))
PY

# `write` never raises an entry above what check allows: it refuses and
# leaves the baseline as it was. Absorbing a pending delta is within it.
printf 'pub fn h() { crate::api::more(); }\n' >>"$src/services/a.rs"
cp "$tmp/baseline.json" "$tmp/before.json"
run write
if [ "$status" = 1 ] && cmp -s "$tmp/baseline.json" "$tmp/before.json" \
  && grep -qF "backend/src/services/a.rs -> crate::api: 2 -> 3" "$tmp/out"; then
  ok "write refuses to raise an entry and leaves the baseline unchanged"
else
  ko "write raise: exit $status"; cat "$tmp/out"
fi
pending services/a.rs 1 2027-01-14
run write
baseline_is 'doc["files"]["services/a.rs"]["api"] == 3 and doc["pending"] == {}' \
  "write absorbs a pending delta, which check already allows"
printf 'pub fn i() { crate::api::more(); }\n' >>"$src/services/a.rs"
AK_LAYERING_ALLOW_RAISE=1 run write
baseline_is 'doc["files"]["services/a.rs"]["api"] == 4' "AK_LAYERING_ALLOW_RAISE=1 lets a reviewed raise through"

# A top-level module in no layer fails, once per module.
mkdir -p "$src/newmod"
printf 'pub fn n() {}\n' >"$src/newmod/a.rs"
printf 'pub fn m() {}\n' >"$src/newmod/b.rs"
run check
[ "$status" = 1 ] && [ "$(grep -c 'Module outside every layer' "$tmp/out")" = 1 ] \
  && ok "a module in no layer fails, once" || { ko "unknown module: exit $status"; cat "$tmp/out"; }
rm -r "$src/newmod"

# The stripper is a linear scan (CodeQL flagged the regex it replaced for
# exponential backtracking): pathological inputs finish in well under a second (the limit is 5 s for
# shared runners), and
# raw strings, nested comments, escapes, char literals and lifetimes strip
# exactly.
if python3 - "$L" <<'PY'
import importlib.util, sys, time
spec = importlib.util.spec_from_file_location("l", sys.argv[1])
L = importlib.util.module_from_spec(spec); spec.loader.exec_module(L)
start = time.monotonic()
for t in ('r"' + "\n" * 50000, 'r#"' + "\n" * 50000, '"' + "\\n" * 50000, "/*" * 20000):
    assert L.strip(t).count("\n") == t.count("\n")
assert time.monotonic() - start < 5.0, time.monotonic() - start
t = ('a // crate::api::x\nb /* c /* crate::api */ d */ e\n'
     'let s = r#"crate::api "q" "#; let t = "e \\" crate::api"; let c = \'"\';\n'
     'let b = br#"crate::api"#; fn f<\'a>(x: &\'a str) { crate::api::y(); }\n')
r = L.strip(t)
assert len(r) == len(t) and r.count("crate::api") == 1 and "<'a>" in r, r
PY
then ok "the stripper is linear on pathological input and exact on literals"; else ko "stripper"; fi

# The repository itself is at its baseline.
status=0; python3 "$L" check >"$tmp/out" 2>&1 || status=$?
[ "$status" = 0 ] && ok "this repository passes its own baseline" || { ko "repo"; cat "$tmp/out"; }

echo "layering.py self-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
