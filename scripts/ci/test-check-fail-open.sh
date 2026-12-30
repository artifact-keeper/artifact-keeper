#!/usr/bin/env bash
# Self-test for scripts/ci/check-fail-open.py, the fail-open ratchet (#6824).
#
# Each rule must go red on a deliberately added violation, and must not count
# the same text where it is harmless: in a test module, a comment, a string
# (for the Rust rules), a module outside the gate, a blessed macro or the
# schema layer (for the SQL rule). A count that falls only notices, a raised
# baseline fails `raises`, and a renamed gate module fails `check`. The ak-gates
# crate is read next to the src tree, without its tests and proofs. Each case
# runs against a throwaway tree; ~5s.
# shellcheck disable=SC2015 # `ok` and `ko` never fail
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
C="$HERE/check-fail-open.py"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
pass=0
fail=0
ok() { echo "  ok   $1"; pass=$((pass + 1)); }
ko() { echo "  FAIL $1"; fail=$((fail + 1)); }

src="$tmp/src"
gates="$tmp/crates/ak-gates/src"
mkdir -p "$src/services" "$src/api/handlers" "$src/db" "$gates"
cat >"$src/services/quarantine_service.rs" <<'RS'
pub fn gate(status: Option<&str>) -> Result<(), ()> {
    match status {
        None | Some("clean") => Ok(()),
        _ => Err(()),
    }
}

macro_rules! carries_no_hold_sql {
    () => {
        "(quarantine_status IS NULL \
          OR quarantine_status IN ('released', 'clean', 'unscanned', 'flagged'))"
    };
}

macro_rules! quarantine_may_land_sql {
    () => {
        "quarantine_status IS DISTINCT FROM 'rejected'"
    };
}

pub fn read(v: Result<u32, ()>) -> Result<u32, ()> {
    // A comment is not code: v.ok() and `_ => Ok(())`.
    let _s = "v.unwrap_or_default() _ => true";
    v
}

#[cfg(test)]
mod tests {
    fn t(s: Option<&str>, v: Result<u32, ()>) -> bool {
        let _ = v.ok();
        match s {
            _ => true,
        }
    }
}
RS
printf 'pub fn evaluate() -> bool { true }\n' >"$src/services/policy_service.rs"
printf 'pub fn upload() {}\n' >"$src/services/artifact_service.rs"
printf 'pub fn classify() -> u8 { 0 }\n' >"$src/services/scan_state.rs"
cat >"$src/services/other.rs" <<'RS'
// Not a gate module: the Rust rules do not look here.
pub fn other(s: Option<&str>, v: Result<u32, ()>) -> bool {
    let _ = v.ok();
    match s {
        _ => true,
    }
}
RS
cat >"$src/api/handlers/x.rs" <<'RS'
pub const LISTED: &str = "SELECT 1 FROM artifacts a WHERE a.quarantine_status = 'quarantined' \
     AND psr.verdict NOT IN ('clean', 'vulnerable')";
// quarantine_status NOT IN ('quarantined', 'rejected') in a comment
#[cfg(test)]
mod tests {
    const T: &str = "quarantine_status NOT IN ('quarantined', 'rejected')";
}
RS
cat >"$src/db/schema.rs" <<'RS'
pub const CHECK: &str = "CHECK (quarantine_status IN ('unscanned', 'clean', 'flagged', \
     'quarantined', 'released', 'rejected'))";
RS
printf 'pub mod services;\n' >"$src/lib.rs"
printf 'pub mod access;\n#[cfg(kani)]\nmod harnesses;\n' >"$gates/lib.rs"
cat >"$gates/access.rs" <<'RS'
pub fn allowed(s: Option<u8>) -> bool {
    // Not code: `_ => true`.
    match s {
        Some(1) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    fn t(s: Option<u8>) -> bool {
        match s {
            _ => true,
        }
    }
}

#[cfg(kani)]
mod proofs {
    fn any(s: Option<u8>, r: Result<u8, ()>) -> bool {
        let _ = r.ok();
        match s {
            Some(1) => false,
            _ => true,
        }
    }
}
RS
printf 'pub fn h(s: Option<u8>) -> bool { match s { _ => true } }\n' >"$gates/harnesses.rs"

run() { # <args...>
  status=0
  AK_FAIL_OPEN_SRC="$src" AK_FAIL_OPEN_BASELINE="$tmp/baseline.json" \
    python3 "$C" "$@" >"$tmp/out" 2>&1 || status=$?
}
expect() { # <status> <grep pattern or ''> <label>
  if [ "$status" = "$1" ] && { [ -z "$2" ] || grep -q -- "$2" "$tmp/out"; }; then
    ok "$3"
  else
    ko "$3 (status $status)"
    cat "$tmp/out"
  fi
}
with() { # <file> <text> <label> <rule> -- appending <text> to <file> fails <rule>
  cp "$src/$1" "$tmp/saved"
  printf '%s\n' "$2" >>"$src/$1"
  run check
  expect 1 "title=Fail-open ratchet: $4::backend/src/$1" "$3"
  cp "$tmp/saved" "$src/$1"
}
without() { # <file> <text> <label> -- appending <text> to <file> changes nothing
  cp "$src/$1" "$tmp/saved"
  printf '%s\n' "$2" >>"$src/$1"
  run check
  expect 0 "" "$3"
  cp "$tmp/saved" "$src/$1"
}

echo "check-fail-open.py self-test"

run write
expect 0 "wildcard-allow 0, status-sql 0, swallowed-read 0" \
  "a fixture with only test, comment, string, macro, schema and non-gate sites counts nothing"
run check
expect 0 "" "check passes on the written baseline"

Q=services/quarantine_service.rs
P=services/policy_service.rs
X=api/handlers/x.rs

echo "wildcard-allow"
with $Q 'fn f(s: Option<&str>) -> Result<(), ()> { match s { Some("rejected") => Err(()), _ => Ok(()) } }' \
  "_ => Ok(()) in a gate module fails" wildcard-allow
with $P 'fn f(s: Option<&str>) -> bool { match s { Some("x") => false, Some(_) | None => true } }' \
  "Some(_) | None => true fails" wildcard-allow
with $P 'fn f(s: Option<&str>, v: &mut Vec<u8>) { match s { Some("x") => v.push(1), _ => {} } }' \
  "_ => {} (no violation recorded) fails" wildcard-allow
with $Q 'fn f(s: &str, c: bool) -> Decision { match s { "a" => Decision::Deny, _ if c => Decision::Allow, _ => Decision::Deny } }' \
  "a guarded catch-all that allows fails" wildcard-allow
with $Q 'fn f(r: Result<bool, ()>) -> Result<(), ()> { match r { Ok(true) => Err(()), Err(_) | Ok(false) => Ok(()) } }' \
  "Err(_) | Ok(false) => Ok(()) fails" wildcard-allow
with $Q 'fn f(r: Result<bool, ()>) -> bool { match r { Ok(true) => false, Ok(false) | Err(_) => true } }' \
  "Ok(false) | Err(_) => true fails" wildcard-allow
with $Q 'fn f(s: &str, now: u8) -> Result<(), ()> { match s { "a" => Err(()), _ if now == now => Ok(()), _ => Err(()) } }' \
  "a guard holding == is read up to its =>" wildcard-allow
without $Q 'fn f(s: Option<&str>) -> Result<(), ()> { match s { Some("clean") => Ok(()), _ => Err(()) } }' \
  "a catch-all that refuses passes"
without services/other.rs 'fn f(s: &str) -> bool { match s { "a" => false, _ => true } }' \
  "a catch-all outside the gate modules passes"

echo "status-sql"
with $X 'pub const A: &str = "SELECT 1 FROM artifacts WHERE quarantine_status NOT IN ('"'"'quarantined'"'"', '"'"'rejected'"'"')";' \
  "NOT IN ('quarantined', 'rejected') fails" status-sql
with $X 'pub const A: &str = "UPDATE artifacts SET x = 1 WHERE s IS DISTINCT FROM '"'"'rejected'"'"'";' \
  "IS DISTINCT FROM 'rejected' fails, whatever the column" status-sql
with $X 'pub const A: &str = "WHERE a.quarantine_status <> '"'"'clean'"'"'";' \
  "quarantine_status <> 'clean' fails" status-sql
with $X 'pub const A: &str = "WHERE (a.quarantine_status IS NULL OR a.quarantine_status \
     IN ('"'"'released'"'"', '"'"'clean'"'"', '"'"'unscanned'"'"', '"'"'flagged'"'"'))";' \
  "an allow-list copy across a string continuation fails" status-sql
with $X 'pub const A: &str = "COALESCE(quarantine_status IN ('"'"'quarantined'"'"', '"'"'rejected'"'"'), false)";' \
  "a hold-set copy fails" status-sql
with $Q 'pub const A: &str = "WHERE quarantine_status NOT IN ('"'"'quarantined'"'"', '"'"'rejected'"'"')";' \
  "a copy outside the blessed macros of the same file fails" status-sql
with $X 'pub const A: &str = "WHERE NOT (a.quarantine_status = '"'"'quarantined'"'"' OR a.quarantine_status = '"'"'rejected'"'"')";' \
  "NOT ( in front of the column fails" status-sql
with $X 'pub const A: &str = "WHERE quarantine_status <> ALL(ARRAY['"'"'quarantined'"'"', '"'"'rejected'"'"'])";' \
  "<> ALL(ARRAY[...]) of statuses fails" status-sql
with $X 'pub const A: &str = "WHERE s = ANY (ARRAY['"'"'quarantined'"'"'])";' \
  "= ANY(ARRAY[...]) of statuses fails" status-sql
with $X 'pub const A: &str = "WHERE CASE quarantine_status WHEN '"'"'rejected'"'"' THEN false ELSE true END";' \
  "CASE quarantine_status ... ELSE true fails" status-sql
with $X 'pub const A: &str = "WHERE CASE WHEN a.quarantine_status = '"'"'rejected'"'"' THEN false ELSE true END";' \
  "CASE WHEN quarantine_status ... ELSE true fails" status-sql
with $X 'macro_rules! carries_no_hold_sql { () => { "quarantine_status IS NULL OR quarantine_status IN ('"'"'clean'"'"', '"'"'flagged'"'"')" }; }' \
  "a blessed macro name defined in another file is counted" status-sql
without $X 'pub const A: &str = "ORDER BY CASE a.quarantine_status WHEN '"'"'rejected'"'"' THEN 0 ELSE 2 END";' \
  "a sort order CASE passes"
without $X 'pub const A: &str = concat!("WHERE id = $1 AND ", quarantine_may_land_sql!());' \
  "a blessed macro call passes"
without $X 'pub const A: &str = "WHERE s.verdict IN ('"'"'clean'"'"', '"'"'flagged'"'"')";' \
  "a list of non-hold statuses away from the column passes"
COPY_OPEN='-- the compile-checked macro (pinned by a test there).'
COPY_SQL='WHERE NOT (a.quarantine_status IS NULL OR a.quarantine_status = '"'"'released'"'"')'
without services/artifact_service.rs "pub const U: &str = \"ON CONFLICT DO UPDATE SET
    $COPY_OPEN
    $COPY_SQL,
    name = EXCLUDED.name\";" \
  "a listed blessed copy passes"
with services/artifact_service.rs "pub const U: &str = \"ON CONFLICT DO UPDATE SET
    $COPY_SQL,
    name = EXCLUDED.name\";" \
  "the copy without its opening is counted" status-sql
with services/artifact_service.rs "pub const U: &str = \"$COPY_OPEN $COPY_OPEN
    $COPY_SQL,
    name = EXCLUDED.name\";" \
  "a copy whose opening appears twice is counted" status-sql
with services/artifact_service.rs "pub const U: &str = \"$COPY_OPEN
    name = EXCLUDED.name, $COPY_SQL\";" \
  "SQL after the copy's end is counted" status-sql
with $X "pub const U: &str = \"$COPY_OPEN
    $COPY_SQL,
    name = EXCLUDED.name\";" \
  "the copy's opening in another file exempts nothing" status-sql
without db/schema.rs 'pub const B: &str = "quarantine_status NOT IN ('"'"'quarantined'"'"')";' \
  "the schema layer is exempt"

echo "swallowed-read"
with $P 'async fn f(db: &Db) -> Vec<Policy> { load(db).await.unwrap_or_default() }' \
  ".unwrap_or_default() in a gate module fails" swallowed-read
with services/scan_state.rs 'fn f(r: Result<bool, ()>) -> Option<bool> { r.ok() }' \
  ".ok() in a gate module fails" swallowed-read
with $Q 'async fn held(db: &Db) -> bool { read(db).await.unwrap_or(false) }' \
  ".unwrap_or(false) in a gate module fails" swallowed-read
with $Q 'async fn held(db: &Db) -> bool { read(db).await.unwrap_or_else(|_| false) }' \
  ".unwrap_or_else(|_| false) fails" swallowed-read
with $P 'async fn load(db: &Db) -> Vec<Policy> { read(db).await.unwrap_or_else(|_e| Vec::new()) }' \
  ".unwrap_or_else(|_e| Vec::new()) fails" swallowed-read
with $Q 'async fn held(db: &Db) -> bool { read(db).await.map_or(false, |v| v) }' \
  ".map_or(false, ..) fails" swallowed-read
with $Q 'async fn held(db: &Db) -> bool { matches!(read(db).await, Ok(true)) }' \
  "matches!(<read>.await, Ok(true)) fails" swallowed-read
without $Q 'async fn gate(db: &Db) -> Result<(), ()> { if let Ok(true) = read(db).await { return Err(()); } Err(()) }' \
  "if let Ok(true) = read().await is a documented gap (not counted)"
without services/other.rs 'fn f(r: Result<bool, ()>) -> Option<bool> { r.ok() }' \
  ".ok() outside the gate modules passes"

echo "ak-gates"
G=crates/ak-gates/src/access.rs
with_gates() { # <text> <label> <rule> -- appending <text> to ak-gates fails <rule>
  cp "$gates/access.rs" "$tmp/saved"
  printf '%s\n' "$1" >>"$gates/access.rs"
  run check
  expect 1 "file=backend/$G,line=$(wc -l <"$gates/access.rs"),title=Fail-open ratchet: $3::backend/$G has 1 " "$2"
  cp "$tmp/saved" "$gates/access.rs"
}
run list
expect 0 "" "list runs on a tree with ak-gates"
[ ! -s "$tmp/out" ] && ok "test and cfg(kani) code in ak-gates is not counted, inline or in its own file" \
  || { ko "test and cfg(kani) code in ak-gates is not counted, inline or in its own file"; cat "$tmp/out"; }
with_gates 'pub fn f(s: Option<u8>) -> bool { match s { Some(1) => false, _ => true } }' \
  "_ => true in ak-gates fails, with the crate's path and line" wildcard-allow
with_gates 'pub fn f(r: Result<bool, ()>) -> bool { r.unwrap_or(true) }' \
  ".unwrap_or(true) in ak-gates fails" swallowed-read
cp "$gates/access.rs" "$tmp/saved"
sed -i '/^#\[cfg(kani)\]$/d' "$gates/access.rs"
run check
expect 1 "title=Fail-open ratchet: wildcard-allow::backend/$G" \
  "the same proof code without its cfg(kani) is counted"
cp "$tmp/saved" "$gates/access.rs"
mv "$tmp/crates/ak-gates" "$tmp/crates/ak-gate"
run check
expect 1 "gate module missing::backend/crates/ak-gates/src " "a missing ak-gates crate fails check"
run write
expect 1 "not in the tree: backend/crates/ak-gates/src" "a missing ak-gates crate fails write"
mv "$tmp/crates/ak-gate" "$tmp/crates/ak-gates"

echo "baseline"
printf '%s\n' 'fn f(r: Result<bool, ()>) -> Option<bool> { r.ok() }' >>"$src/$P"
run write
cp "$tmp/baseline.json" "$tmp/old.json"
expect 0 "swallowed-read 1" "write records a site"
cp "$src/services/scan_state.rs" "$src/$P"
run check
expect 0 "Fail-open ratchet can tighten" "a count that falls notices and passes"
run write
run raises "$tmp/old.json"
expect 0 "raises no baseline count" "a lowered baseline is not a raise"
cp "$tmp/baseline.json" "$tmp/low.json"
cp "$tmp/old.json" "$tmp/baseline.json"
run raises "$tmp/low.json"
expect 1 "title=Fail-open baseline raised::swallowed-read backend/src/$P: 0 -> 1" \
  "a raised baseline fails raises"
printf 'not json' >"$tmp/broken.json"
run raises "$tmp/broken.json"
expect 1 "title=Fail-open baseline not checked" "an unreadable base baseline fails raises"
run raises "$tmp/missing.json"
expect 1 "title=Fail-open baseline not checked" "a missing base baseline fails raises"
cp "$tmp/low.json" "$tmp/baseline.json"
mv "$src/services/scan_state.rs" "$src/services/scan_states.rs"
run check
expect 1 "gate module missing" "a renamed gate module fails check"
mv "$src/services/scan_states.rs" "$src/services/scan_state.rs"

echo "the tree"
status=0
python3 "$C" check >"$tmp/out" 2>&1 || status=$?
expect 0 "" "the tree is within the committed baseline"

echo "check-fail-open.py self-test: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
