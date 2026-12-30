#!/usr/bin/env bash
# Checks the proofs in this directory with AnTT, the proof assistant that
# ships with Rattle (https://github.com/anthropics/rattle), then breaks them on
# purpose and requires each break to be rejected.
#
#   formal/rattle/check.sh
#
# Needs x86-64 Linux, git, rustup and a C compiler. The first run fetches
# Rattle at the pinned commit into .rattle/ and builds only the proof checker,
# not the Rattle compiler. Set ANTT to use a checker you already built.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

RATTLE_COMMIT=3237c1496bb7566637d2bacf51c67d8c984d4e56

if [ ! -d .rattle/antt/lib ]; then
  git init -q .rattle
  git -C .rattle fetch -q --depth 1 https://github.com/anthropics/rattle "$RATTLE_COMMIT"
  git -C .rattle checkout -q FETCH_HEAD
fi
if [ -d .rattle/.git ] && [ "$(git -C .rattle rev-parse HEAD)" != "$RATTLE_COMMIT" ]; then
  echo ".rattle is not at $RATTLE_COMMIT; delete it and run again" >&2
  exit 1
fi
if [ -z "${ANTT:-}" ]; then
  (cd .rattle/antt && cargo build --release -p antt -p antt-core)
  ANTT="$PWD/.rattle/antt/target/release/antt"
fi
export ANTT_CACHE_DIR="$PWD/.cache"

if grep -nE '(^|[^[:alnum:]])(axiom|postulate)([^[:alnum:]]|$)' maven/src/*.antt; then
  echo "the proofs must not assume anything" >&2
  exit 1
fi
(cd maven && "$ANTT" check --no-cache src)

# A check counts only once it has been seen to fail.
broken=.cache/broken
trap 'rm -rf "$broken"' EXIT
must_reject() { # <what is broken> <file> <sed expression>
  rm -rf "$broken"
  mkdir -p .cache
  cp -R maven "$broken"
  sed -i 's#"\.\./\.rattle/#"../../.rattle/#g' "$broken/antt-project.json"
  sed -i "$3" "$broken/src/$2"
  if cmp -s "maven/src/$2" "$broken/src/$2"; then
    echo "NOT APPLIED: $1" >&2
    exit 1
  fi
  local out
  if out=$(cd "$broken" && "$ANTT" check --no-cache src 2>&1); then
    echo "ACCEPTED A BROKEN PROOF: $1" >&2
    exit 1
  fi
  if ! grep -qE '[1-9][0-9]* rejected' <<<"$out"; then
    echo "FAILED FOR ANOTHER REASON: $1" >&2
    echo "$out" >&2
    exit 1
  fi
  echo "rejected, as it must be: $1"
}
must_reject "a number ranks below a nested list" Order.antt \
  's/^cmp (num _ _) (sub _ _) = Greater/cmp (num _ _) (sub _ _) = Less/'
must_reject "the release qualifier has the wrong rank" Order.antt \
  's/^release = \[ 53 \]/release = [ 52 ]/'
must_reject "the cycle is not a cycle" Cycle.antt \
  's/(cmp v1-0_rc v1 ≡ Less)/(cmp v1 v1-0_rc ≡ Less)/'
must_reject "the text order need not be transitive" Canonical.antt \
  '0,/pub trans : .*/s/pub trans : .*/pub trans : (x : A) → le x x ≡ true/'
