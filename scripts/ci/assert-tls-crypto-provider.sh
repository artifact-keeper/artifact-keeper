#!/usr/bin/env bash
# =============================================================================
# assert-tls-crypto-provider.sh: the TLS provider canary assertion (#6754)
# =============================================================================
# Reads ak_tls_crypto_provider_info from a running backend and fails unless it
# names the expected provider (and, optionally, the PQ setting and the exact
# key-exchange group list). The Rocky canary for 1.13.0 (#6728: run the rc
# with the default aws-lc-rs provider for a full release gate plus 48 hours)
# runs it against the canary instance before and after the soak:
#
#   ADMIN_USER=admin ADMIN_PASS=... \
#     scripts/ci/assert-tls-crypto-provider.sh https://ak.example aws-lc-rs on
#
# RELEASING.md step 9 is where the canary operator runs it. The password and
# the session token go to curl on stdin (--data @-, -K -), never in argv.
#
# Usage: assert-tls-crypto-provider.sh BASE_URL PROVIDER [PQ] [KX_GROUPS]
#   PROVIDER   aws-lc-rs | ring
#   PQ         on | off | required   (optional)
#   KX_GROUPS  e.g. X25519MLKEM768,secp384r1,X25519,secp256r1 (optional)
# Env: ADMIN_USER (default admin), ADMIN_PASS (required unless METRICS_FILE),
#      METRICS_FILE: read the exposition from this file instead (self-test).
# Exit: 0 match, 1 mismatch or metric missing, 2 usage or fetch error.
# =============================================================================
set -uo pipefail

usage(){ sed -n '/^# Usage:/,/^# Exit:/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[ $# -ge 2 ] && [ $# -le 4 ] || usage
BASE="${1%/}"; WANT_P="$2"; WANT_PQ="${3:-}"; WANT_G="${4:-}"
case "$WANT_P" in aws-lc-rs|ring) ;; *) echo "PROVIDER must be aws-lc-rs or ring" >&2; exit 2 ;; esac
case "$WANT_PQ" in ""|on|off|required) ;; *) echo "PQ must be on, off or required" >&2; exit 2 ;; esac

if [ -n "${METRICS_FILE:-}" ]; then
  body="$(cat "$METRICS_FILE" 2>/dev/null)" || { echo "cannot read ${METRICS_FILE}" >&2; exit 2; }
else
  if [ -z "${ADMIN_PASS:-}" ]; then
    echo "set ADMIN_PASS (or METRICS_FILE)" >&2
    exit 2
  fi
  # jq reads the password from its environment, not argv; curl reads the
  # body from stdin.
  tok="$(ADMIN_USER="${ADMIN_USER:-admin}" jq -nc '{username:env.ADMIN_USER,password:env.ADMIN_PASS}' \
    | curl -sf --max-time 20 -X POST "${BASE}/api/v1/auth/login" -H 'Content-Type: application/json' --data @- \
    | jq -r '.access_token // empty')"
  [ -n "$tok" ] || { echo "login to ${BASE} failed" >&2; exit 2; }
  # The bearer token goes in a curl config read from stdin.
  body="$(printf 'header = "Authorization: Bearer %s"\n' "$tok" \
    | curl -sf --max-time 30 -K - "${BASE}/api/v1/admin/metrics")" \
    || { echo "GET ${BASE}/api/v1/admin/metrics failed" >&2; exit 2; }
fi

line="$(grep -E '^ak_tls_crypto_provider_info[{ ]' <<<"$body" | head -1)"
if [ -z "$line" ]; then
  echo "FAIL: ak_tls_crypto_provider_info is not exported (a backend before 1.13.0?)"
  exit 1
fi
echo "metric: ${line}"
label(){ sed -n "s/.*[{,]$1=\"\\([^\"]*\\)\".*/\\1/p" <<<"$line"; }
got_p="$(label provider)"; got_pq="$(label pq)"; got_g="$(label kx_groups)"
value="$(awk '{print $NF}' <<<"$line")"
rc=0
[ "$got_p" = "$WANT_P" ] || { echo "FAIL: provider=${got_p:-missing}, want ${WANT_P}"; rc=1; }
[ -z "$WANT_PQ" ] || [ "$got_pq" = "$WANT_PQ" ] || { echo "FAIL: pq=${got_pq:-missing}, want ${WANT_PQ}"; rc=1; }
[ -z "$WANT_G" ] || [ "$got_g" = "$WANT_G" ] || { echo "FAIL: kx_groups=${got_g:-missing}, want ${WANT_G}"; rc=1; }
case "$value" in 1|1.0|1e0) ;; *) echo "FAIL: gauge value ${value}, want 1"; rc=1 ;; esac
[ "$rc" -eq 0 ] && echo "OK: provider=${got_p} pq=${got_pq} kx_groups=${got_g}"
exit "$rc"
