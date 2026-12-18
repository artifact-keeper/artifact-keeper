#!/usr/bin/env bash
#
# Self-test for scripts/ci/crypto-provider-graph.py (#6729).
#
# Runs the script against a fake `cargo` on PATH, so it needs no Rust
# toolchain and no registry. The cases are the ones that decide whether the
# gate can go quiet by mistake: a provider that appears or disappears, a
# second resolved version of a provider, a provider feature that flips
# (rustls `prefer-post-quantum`), and a cargo failure that must not read as
# "graph unchanged".
#
# Usage: bash scripts/ci/test-crypto-provider-graph.sh
set -uo pipefail

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/crypto-provider-graph.py"
[ -f "$SCRIPT" ] || { echo "cannot find crypto-provider-graph.py next to this test" >&2; exit 2; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
fails=0

pass() { printf '  \033[32mPASS\033[0m  %s\n' "$*"; }
fail() { printf '  \033[31mFAIL\033[0m  %s\n' "$*"; fails=$((fails + 1)); }

# The fake cargo answers `cargo tree ... -i <spec> [--depth N] -f <fmt>` from
# $FAKE_GRAPH/<spec>.{absent,ambiguous,deps,features,fail}.
mkdir -p "$WORK/bin"
cat > "$WORK/bin/cargo" <<'FAKE'
#!/usr/bin/env bash
spec="" fmt="" depth=""
while [ $# -gt 0 ]; do
  case "$1" in
    -i) spec="$2"; shift ;;
    -f) fmt="$2"; shift ;;
    --depth) depth="$2"; shift ;;
  esac
  shift
done
d="$FAKE_GRAPH"
if [ -e "$d/$spec.fail" ]; then echo "error: failed to download" >&2; exit 101; fi
if [ -e "$d/$spec.absent" ]; then
  echo "error: package ID specification \`$spec\` did not match any packages" >&2; exit 101
fi
if [ -e "$d/$spec.offedge" ]; then echo "warning: nothing to print." >&2; exit 0; fi
if [ -e "$d/$spec.ambiguous" ]; then
  echo "error: There are multiple \`$spec\` packages in your project, and the specification \`$spec\` is ambiguous." >&2
  echo "Please re-run this command with one of the following specifications:" >&2
  sed 's/^/  /' "$d/$spec.ambiguous" >&2
  exit 101
fi
if [ "$fmt" = "{f}" ]; then cat "$d/$spec.features" 2>/dev/null; exit 0; fi
echo "$spec v1.0.0"
if [ "$depth" = "1" ]; then
  [ -e "$d/$spec.deps" ] && sed 's/$/ v9.9.9/' "$d/$spec.deps"
  echo "[dev-dependencies]"
  echo "artifact-keeper-backend v1.12.4 (/src/backend) (*)"
fi
exit 0
FAKE
chmod +x "$WORK/bin/cargo"

# A graph shaped like main's: ring and aws-lc-rs present, no FIPS module.
base_graph() {
  local g="$1"
  rm -rf "$g"; mkdir -p "$g"
  for c in ring aws-lc-rs aws-lc-sys openssl-sys openssl native-tls tokio-rustls hyper-rustls sqlx-core reqwest redis; do
    : > "$g/$c.deps"
  done
  printf 'rustls\nsqlx-core\n' > "$g/ring.deps"
  printf 'rustls\njsonwebtoken\n' > "$g/aws-lc-rs.deps"
  : > "$g/aws-lc-fips-sys.offedge"
  printf 'aws-lc-rs,aws_lc_rs,log,prefer-post-quantum,ring,std,tls12\n' > "$g/rustls.features"
  printf 'aws-lc-sys,prebuilt-nasm\n' > "$g/aws-lc-rs.features"
}

graph() { PATH="$WORK/bin:$PATH" FAKE_GRAPH="$1" python3 "$SCRIPT" "${@:2}" 2>&1; }

expect() { # <label> <want-exit> <needle> <got-exit> <output>
  local label="$1" want="$2" needle="$3" got="$4" out="$5"
  if [ "$got" != "$want" ]; then
    fail "$label: expected exit $want, got $got"
    printf '%s\n' "$out" | sed 's/^/        /' >&2
  elif [ -n "$needle" ] && ! printf '%s\n' "$out" | grep -qF -- "$needle"; then
    fail "$label: exit $got correct but output lacks '$needle'"
    printf '%s\n' "$out" | sed 's/^/        /' >&2
  else
    pass "$label (exit $got)"
  fi
}

echo "crypto-provider-graph (#6729)"
G="$WORK/graph"
B="$WORK/baseline"

# 1. update then check on the same graph is clean; the baseline drops
#    versions, the "(*)" dedupe marker and section labels.
base_graph "$G"
out="$(graph "$G" update --baseline "$B")"; rc=$?
expect "update writes a baseline" 0 "wrote" "$rc" "$out"
if grep -q 'v9.9.9\|(\*)\|\[dev-dependencies\]' "$B"; then
  fail "baseline carries versions or tree decorations"; sed 's/^/        /' "$B" >&2
else
  pass "baseline is names only"
fi
if grep -qx '\[provider aws-lc-fips-sys\] absent' "$B"; then
  pass "a crate only off the selected edges is recorded as absent"
else
  fail "aws-lc-fips-sys should be absent"; sed 's/^/        /' "$B" >&2
fi
out="$(graph "$G" check --baseline "$B")"; rc=$?
expect "unchanged graph passes" 0 "matches" "$rc" "$out"

# 2. A new direct user of ring.
base_graph "$G"; printf 'rustls\nsqlx-core\nnew-crate\n' > "$G/ring.deps"
out="$(graph "$G" check --baseline "$B")"; rc=$?
expect "new ring dependent fails" 1 "+  new-crate" "$rc" "$out"

# 3. The FIPS module enters the graph.
base_graph "$G"; rm "$G/aws-lc-fips-sys.offedge"; printf 'aws-lc-rs\n' > "$G/aws-lc-fips-sys.deps"
out="$(graph "$G" check --baseline "$B")"; rc=$?
expect "aws-lc-fips-sys appearing fails" 1 "+[provider aws-lc-fips-sys] versions=1" "$rc" "$out"

# 4. rustls loses prefer-post-quantum (the hybrid group drops to last place).
base_graph "$G"; printf 'aws-lc-rs,aws_lc_rs,log,ring,std,tls12\n' > "$G/rustls.features"
out="$(graph "$G" check --baseline "$B")"; rc=$?
expect "prefer-post-quantum flip fails" 1 "-  prefer-post-quantum" "$rc" "$out"

# 5. A second ring version resolves.
base_graph "$G"; printf 'ring@0.16.20\nring@0.17.14\n' > "$G/ring.ambiguous"
printf 'rustls\n' > "$G/ring@0.16.20.deps"; printf 'rustls\nsqlx-core\n' > "$G/ring@0.17.14.deps"
out="$(graph "$G" check --baseline "$B")"; rc=$?
expect "second ring version fails" 1 "+[provider ring] versions=2" "$rc" "$out"

# 6. native-tls leaves the graph.
base_graph "$G"; rm "$G/native-tls.deps"; : > "$G/native-tls.absent"
out="$(graph "$G" check --baseline "$B")"; rc=$?
expect "native-tls disappearing fails" 1 "+[provider native-tls] absent" "$rc" "$out"

# 7. A cargo failure is an error, never "unchanged".
base_graph "$G"; : > "$G/ring.fail"
out="$(graph "$G" check --baseline "$B")"; rc=$?
expect "cargo failure is exit 2" 2 "failed to download" "$rc" "$out"

# 8. A missing baseline fails.
base_graph "$G"
out="$(graph "$G" check --baseline "$WORK/nope")"; rc=$?
expect "missing baseline fails" 1 "is missing" "$rc" "$out"

# 9. Features outside the TLS filter are not recorded.
if grep -qx '  log' "$B" || grep -qx '  std' "$B"; then
  fail "unrelated features leaked into the baseline"
else
  pass "only provider-relevant features are recorded"
fi

if [ "$fails" -ne 0 ]; then
  echo "$fails case(s) failed"
  exit 1
fi
echo "all cases passed"
