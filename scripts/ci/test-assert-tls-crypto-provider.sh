#!/usr/bin/env bash
#
# Self-test for scripts/ci/assert-tls-crypto-provider.sh (#6754): the canary
# assertion must fail on every mismatch, including a missing metric, so a
# canary run cannot pass on the wrong provider.
#
# Usage: bash scripts/ci/test-assert-tls-crypto-provider.sh
set -uo pipefail

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/assert-tls-crypto-provider.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
fails=0
pass() { printf '  PASS  %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; fails=$((fails + 1)); }

DEFAULT='ak_tls_crypto_provider_info{provider="aws-lc-rs",pq="on",kx_groups="X25519MLKEM768,X25519,secp256r1,secp384r1"} 1'
RING='ak_tls_crypto_provider_info{provider="ring",pq="off",kx_groups="X25519,secp256r1,secp384r1"} 1'

case_(){ # label want-exit metrics-text args...
  local label="$1" want="$2" text="$3"; shift 3
  printf '# HELP x\n%s\nak_other 3\n' "$text" >"${WORK}/m"
  METRICS_FILE="${WORK}/m" bash "$SCRIPT" http://unused "$@" >"${WORK}/out" 2>&1
  local got=$?
  if [ "$got" = "$want" ]; then pass "$label (exit $got)"; else fail "$label: want exit $want, got $got"; sed 's/^/      /' "${WORK}/out"; fi
}

echo "assert-tls-crypto-provider (#6754)"
case_ "default matches provider only" 0 "$DEFAULT" aws-lc-rs
case_ "default matches provider, pq and groups" 0 "$DEFAULT" aws-lc-rs on X25519MLKEM768,X25519,secp256r1,secp384r1
case_ "ring rollback matches" 0 "$RING" ring off
case_ "ring where aws-lc-rs is expected fails" 1 "$RING" aws-lc-rs
case_ "pq off where on is expected fails" 1 "${DEFAULT/pq=\"on\"/pq=\"off\"}" aws-lc-rs on
case_ "a different group list fails" 1 "$DEFAULT" aws-lc-rs on X25519,secp256r1,secp384r1
case_ "a missing metric fails" 1 "ak_build_info{version=\"1.12.4\"} 1" aws-lc-rs
case_ "a zero gauge fails" 1 "${DEFAULT% 1} 0" aws-lc-rs
case_ "an unknown provider is a usage error" 2 "$DEFAULT" openssl
case_ "a bad pq value is a usage error" 2 "$DEFAULT" aws-lc-rs maybe

[ "$fails" -eq 0 ] || { echo "$fails case(s) failed"; exit 1; }
echo "all cases passed"
