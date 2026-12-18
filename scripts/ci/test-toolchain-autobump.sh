#!/usr/bin/env bash
# =============================================================================
# test-toolchain-autobump.sh - the toolchain auto-bump rewrites every pin that
# has to agree, and only those
# =============================================================================
#
# Runs scripts/ci/toolchain-autobump.py offline (--versions-json) against a
# copy of this repository's real pin files, then asserts:
#   * check-toolchain-pin.sh and check-action-pins.sh still pass on the result
#   * every place that names the compiler moved, and prose did not
#   * tool pins moved in workflows and Dockerfiles together
#   * a second run is a no-op (the daily job must not churn its PR)
#   * nothing newer upstream means nothing changes
#
# No network, ~1s.
# =============================================================================
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BUMP="$HERE/toolchain-autobump.py"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

pass=0
fail=0
check() { # check <name> <command...>
  local name="$1"; shift
  if "$@" >/dev/null 2>&1; then echo "  ok   - $name"; pass=$((pass + 1))
  else echo "  FAIL - $name"; fail=$((fail + 1)); fi
}

copy_repo() {
  local d="$TMP/$1"
  mkdir -p "$d/.github" "$d/scripts/ci" "$d/docker"
  cp "$ROOT/rust-toolchain.toml" "$d/"
  [ -f "$ROOT/.clippy.toml" ] && cp "$ROOT/.clippy.toml" "$d/"
  cp -R "$ROOT/.github/workflows" "$d/.github/"
  cp "$ROOT"/docker/Dockerfile.backend* "$d/docker/"
  cp "$ROOT/scripts/ci/check-toolchain-pin.sh" "$ROOT/scripts/ci/check-action-pins.sh" "$d/scripts/ci/"
  echo "$d"
}

pinned() { sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$1/rust-toolchain.toml" | head -1; }

echo "toolchain-autobump.py:"

# --- a newer stable and newer tools: everything moves together -------------
D="$(copy_repo bump)"
OLD="$(pinned "$D")"
OLD_MM="${OLD%.*}"
NEW="9.${OLD#*.}"        # same minor/patch, far-future major: always newer
NEW_MM="${NEW%.*}"
SUM_X=1111111111111111111111111111111111111111111111111111111111111111
SUM_A=2222222222222222222222222222222222222222222222222222222222222222
cat > "$TMP/v.json" <<EOF
{"rust": "$NEW",
 "crates": {"cargo-nextest": "9.0.0", "cargo-llvm-cov": "9.0.0", "sqlx-cli": "9.0.0",
            "cargo-auditable": "9.0.0", "cargo-cyclonedx": "9.0.0", "cargo-audit": "9.0.0",
            "cargo-chef": "9.0.0"},
 "auditable_sha256": {"x86_64": "$SUM_X", "aarch64": "$SUM_A"}}
EOF
python3 "$BUMP" --repo-root "$D" --versions-json "$TMP/v.json" > "$TMP/out1" 2>&1

check "reports changed=true" grep -qx 'changed=true' "$TMP/out1"
check "rust-toolchain.toml channel moved" grep -q "^channel = \"$NEW\"" "$D/rust-toolchain.toml"
check "prose in rust-toolchain.toml untouched" grep -q "Rust $OLD" "$D/rust-toolchain.toml"
check "no workflow still passes toolchain: $OLD" bash -c "! grep -rqE '^[[:space:]]+toolchain:[[:space:]]*$OLD\$' '$D/.github/workflows'"
check "Dockerfile.backend RUST_VERSION is the full version" grep -qx "ARG RUST_VERSION=$NEW" "$D/docker/Dockerfile.backend"
check "image-tag Dockerfiles take major.minor" grep -qx "ARG RUST_VERSION=$NEW_MM" "$D/docker/Dockerfile.backend.alpine"
check "no Dockerfile still on $OLD_MM" bash -c "! grep -rqE '^ARG RUST_VERSION=$OLD_MM(\\.[0-9]+)?\$' '$D/docker'"
check "check-toolchain-pin.sh passes on the result" env REPO_ROOT="$D" "$D/scripts/ci/check-toolchain-pin.sh"
check "check-action-pins.sh passes on the result" bash -c "cd '$D' && bash scripts/ci/check-action-pins.sh"
check "install-action tool pins moved" grep -rq 'cargo-nextest@9.0.0' "$D/.github/workflows"
check "no unmoved nextest pin left" bash -c "! grep -rqE 'cargo-nextest@0\\.' '$D/.github/workflows'"
check "cargo install --version pins moved" bash -c "! grep -rqE 'cargo install cargo-audit .*--version 0\\.' '$D/.github/workflows'"
check "cargo-auditable moved in the workflows" grep -rq 'cargo-auditable@9.0.0' "$D/.github/workflows"
check "cargo-auditable moved in the Dockerfiles" grep -qx 'ARG CARGO_AUDITABLE_VERSION=9.0.0' "$D/docker/Dockerfile.backend"
check "cargo-auditable checksums moved with it" grep -qx "ARG CARGO_AUDITABLE_SHA256_AARCH64=$SUM_A" "$D/docker/Dockerfile.backend.alpine"
check "cargo-chef moved" grep -qx 'ARG CARGO_CHEF_VERSION=9.0.0' "$D/docker/Dockerfile.backend"

# --- the same answers again: a no-op ---------------------------------------
python3 "$BUMP" --repo-root "$D" --versions-json "$TMP/v.json" > "$TMP/out2" 2>&1
check "a second run changes nothing" grep -qx 'changed=false' "$TMP/out2"

# --- nothing newer upstream: nothing changes -------------------------------
D2="$(copy_repo same)"
cat > "$TMP/same.json" <<EOF
{"rust": "$(pinned "$D2")", "crates": {}}
EOF
python3 "$BUMP" --repo-root "$D2" --versions-json "$TMP/same.json" > "$TMP/out3" 2>&1
check "current pins: changed=false" grep -qx 'changed=false' "$TMP/out3"
check "current pins: no file differs" diff -r "$ROOT/.github/workflows" "$D2/.github/workflows"

# --- an older 'latest' never downgrades -------------------------------------
D3="$(copy_repo older)"
cat > "$TMP/older.json" <<EOF
{"rust": "1.0.0", "crates": {"cargo-nextest": "0.0.1", "cargo-chef": "0.0.1"}}
EOF
python3 "$BUMP" --repo-root "$D3" --versions-json "$TMP/older.json" > "$TMP/out4" 2>&1
check "an older upstream never downgrades" grep -qx 'changed=false' "$TMP/out4"

# --- --dry-run writes nothing -------------------------------------------------
D4="$(copy_repo dry)"
python3 "$BUMP" --repo-root "$D4" --versions-json "$TMP/v.json" --dry-run > "$TMP/out5" 2>&1
check "--dry-run reports the change" grep -qx 'changed=true' "$TMP/out5"
check "--dry-run leaves the files alone" diff "$ROOT/rust-toolchain.toml" "$D4/rust-toolchain.toml"

echo ""
echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
