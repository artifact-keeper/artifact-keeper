#!/usr/bin/env bash
# =============================================================================
# tls-pq-smoke.sh - the built backend image offers X25519MLKEM768 outbound
# =============================================================================
#
# WHY (#6752)
# The backend's outbound TLS (reqwest, object_store, OpenSearch, LDAP, SMTP)
# runs on native-tls, which in a Linux image is OpenSSL. Whether it offers
# hybrid post-quantum key exchange is a property of the image: the OpenSSL it
# links and that OpenSSL's configuration. The UBI image had OpenSSL 3.5 and
# still offered only classical groups, because the RHEL DEFAULT crypto policy
# lists no ML-KEM group. Nothing in the Rust tests can see that, so this runs
# the shipped binary inside the built image.
#
# WHAT
# Two TLS peers (openssl s_server, OpenSSL >= 3.5) on a private network:
#   pq-hybrid   accepts only X25519MLKEM768 (TLS 1.3)
#   pq-classic  accepts only X25519, P-256 and P-384
# The image's own `artifact-keeper tls-probe` (backend/src/cli/tls_probe.rs,
# the same client plain_client_builder builds) GETs each one. s_server -www
# answers with the client's offered groups and the shared ones, so this
# asserts:
#   1. the hybrid-only peer is reached and the shared group is X25519MLKEM768;
#   2. the client's offer starts with X25519MLKEM768 and still lists x25519,
#      secp256r1 and secp384r1, and the classical-only peer is reached;
#   3. control: a classical-only client cannot reach pq-hybrid, so (1) is not
#      vacuous;
#   4. with --stock-conf PATH: OPENSSL_CONF=PATH (the image's unmodified
#      configuration) cannot reach pq-hybrid. This shows the image change is
#      what makes (1) pass, and that the documented rollback works.
#
# USAGE
#   scripts/ci/tls-pq-smoke.sh IMAGE [--stock-conf PATH]
#
#   PEER_IMAGE  the peers' image (default: the ci-mirror alpine:3.24, whose
#               openssl package is 3.5.x); `apk add openssl` runs in it.
#
# Needs docker and network access for `apk add`. Exit 0 when every assertion
# holds, 1 otherwise.
# =============================================================================
set -euo pipefail

usage() {
  echo "usage: $0 IMAGE [--stock-conf PATH]" >&2
  exit 2
}

[ $# -ge 1 ] || usage
IMAGE="$1"
shift
STOCK_CONF=""
while [ $# -gt 0 ]; do
  case "$1" in
    --stock-conf)
      [ $# -ge 2 ] || usage
      STOCK_CONF="$2"
      shift 2
      ;;
    *) usage ;;
  esac
done

PEER_IMAGE="${PEER_IMAGE:-ghcr.io/artifact-keeper/ci-mirror/alpine:3.24}"
SUFFIX="$$-${RANDOM}"
NET="ak-pq-smoke-${SUFFIX}"
HYBRID="ak-pq-hybrid-${SUFFIX}"
CLASSIC="ak-pq-classic-${SUFFIX}"
WORK="$(mktemp -d)"
FAILED=0

cleanup() {
  docker rm -f "$HYBRID" "$CLASSIC" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
  echo "::error title=TLS PQ smoke (#6752)::$*"
  FAILED=1
}

# --- certificates: one CA, one leaf for both peer names ---------------------
chmod 0755 "$WORK"
docker run --rm -v "$WORK:/pq" "$PEER_IMAGE" sh -euc '
  apk add -q --no-cache openssl >/dev/null
  cd /pq
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout ca.key -out ca.pem -days 2 -subj "/CN=ak-pq-smoke CA" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -keyout peer.key -out peer.csr -subj "/CN=pq-peer" 2>/dev/null
  printf "%s\n" "subjectAltName=DNS:pq-hybrid,DNS:pq-classic" \
    "extendedKeyUsage=serverAuth" "basicConstraints=CA:FALSE" > peer.ext
  openssl x509 -req -in peer.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days 2 -extfile peer.ext -out peer.pem 2>/dev/null
  chmod 0644 ca.pem peer.pem peer.key
  echo "peers: $(openssl version)"
'

docker network create "$NET" >/dev/null

start_peer() {
  local name="$1" alias="$2"
  shift 2
  docker run -d --name "$name" --network "$NET" --network-alias "$alias" \
    -v "$WORK:/pq:ro" "$PEER_IMAGE" sh -euc '
      apk add -q --no-cache openssl >/dev/null
      exec openssl s_server -www -accept 4433 -cert /pq/peer.pem -key /pq/peer.key "$@"
    ' sh "$@" >/dev/null
}

start_peer "$HYBRID" pq-hybrid -tls1_3 -groups X25519MLKEM768
start_peer "$CLASSIC" pq-classic -groups X25519:secp256r1:secp384r1

# s_server prints ACCEPT once it listens.
for peer in "$HYBRID" "$CLASSIC"; do
  for _ in $(seq 1 60); do
    if docker logs "$peer" 2>&1 | grep -q '^ACCEPT'; then continue 2; fi
    if [ "$(docker inspect -f '{{.State.Running}}' "$peer")" != "true" ]; then break; fi
    sleep 1
  done
  docker logs "$peer" >&2 || true
  echo "::error title=TLS PQ smoke (#6752)::peer ${peer} did not start" >&2
  exit 1
done

# probe HOST [extra docker run args...]: runs the image's tls-probe, prints
# its output, and leaves the exit status in PROBE_RC and the output in PROBE_OUT.
probe() {
  local host="$1"
  shift
  set +e
  PROBE_OUT="$(docker run --rm --network "$NET" -v "$WORK:/pq:ro" "$@" "$IMAGE" \
    artifact-keeper tls-probe --ca-file /pq/ca.pem --print-body "https://${host}:4433/" 2>&1)"
  PROBE_RC=$?
  set -e
  echo "--- tls-probe ${host} (exit ${PROBE_RC})"
  printf '%s\n' "$PROBE_OUT" | grep -E 'tls-probe|Supported groups|Shared groups|Protocol|alert' || printf '%s\n' "$PROBE_OUT"
}

field() {
  printf '%s\n' "$PROBE_OUT" | sed -n "s/^$1: *//p" | head -n1
}

# 1. Hybrid-only peer.
probe pq-hybrid
if [ "$PROBE_RC" -ne 0 ]; then
  fail "the image's outbound client could not reach a peer that accepts only X25519MLKEM768"
elif [ "$(field 'Shared groups')" != "X25519MLKEM768" ]; then
  fail "hybrid-only peer: shared groups '$(field 'Shared groups')', expected X25519MLKEM768"
fi

# 2. Classical-only peer, and the shape of the offer.
probe pq-classic
if [ "$PROBE_RC" -ne 0 ]; then
  fail "the image's outbound client could not reach a classical-only (X25519, P-256, P-384) peer"
else
  offered="$(field 'Supported groups')"
  case "$offered" in
    X25519MLKEM768:*) ;;
    *) fail "offered groups '${offered}' do not start with X25519MLKEM768" ;;
  esac
  for g in x25519 secp256r1 secp384r1; do
    case ":${offered}:" in
      *":${g}:"*) ;;
      *) fail "offered groups '${offered}' lack the classical fallback ${g}" ;;
    esac
  done
fi

# 3. Control: the hybrid peer really refuses classical key exchange.
set +e
docker run --rm --network "$NET" -v "$WORK:/pq:ro" "$PEER_IMAGE" sh -c '
  apk add -q --no-cache openssl >/dev/null
  printf "GET / HTTP/1.0\r\n\r\n" | openssl s_client -quiet -CAfile /pq/ca.pem \
    -groups X25519:secp256r1:secp384r1 -connect pq-hybrid:4433 -servername pq-hybrid
' >/dev/null 2>&1
control_rc=$?
set -e
if [ "$control_rc" -eq 0 ]; then
  fail "control: a classical-only client reached pq-hybrid, so check 1 proves nothing"
else
  echo "--- control: classical-only client refused by pq-hybrid (exit ${control_rc})"
fi

# 4. Optional: the stock configuration does not offer ML-KEM (rollback works).
if [ -n "$STOCK_CONF" ]; then
  probe pq-hybrid -e "OPENSSL_CONF=${STOCK_CONF}"
  if [ "$PROBE_RC" -eq 0 ]; then
    fail "OPENSSL_CONF=${STOCK_CONF} still reached the hybrid-only peer: the rollback does not remove ML-KEM, or the image change is not what offers it"
  elif [ "$PROBE_RC" -ne 1 ]; then
    fail "OPENSSL_CONF=${STOCK_CONF}: tls-probe exited ${PROBE_RC}, not with a failed request (1)"
  else
    echo "--- stock configuration (${STOCK_CONF}) refused by pq-hybrid, as expected"
  fi
fi

if [ "$FAILED" -ne 0 ]; then
  echo "TLS PQ smoke: FAILED for ${IMAGE}" >&2
  exit 1
fi
echo "TLS PQ smoke: ${IMAGE} offers X25519MLKEM768 first and keeps X25519, P-256 and P-384"
