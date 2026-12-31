#!/usr/bin/env bash
# Verify TLS at the Compose edge using the shipped Caddy image and Caddyfile.
# The handshake needs no backend, web UI, published ports, or external CA.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/../.."

image=$(docker compose --env-file /dev/null -f docker-compose.yml config --format json |
  jq -er '.services.caddy.image | select(type == "string" and length > 0)')
peer_image="${PEER_IMAGE:-ghcr.io/artifact-keeper/ci-mirror/alpine:3.24}"
work=$(mktemp -d)
container="ak-pq-edge-${work##*.}"

cleanup() {
  local status=$?
  if [ "$status" -ne 0 ]; then
    docker logs --tail 50 "$container" >&2 || true
  fi
  docker rm -fv "$container" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

docker run -d --name "$container" \
  --env SITE_ADDRESS=localhost \
  --mount "type=bind,source=$PWD/docker/Caddyfile,target=/etc/caddy/Caddyfile,readonly" \
  "$image" >/dev/null

for ((attempt = 0; attempt < 30; attempt++)); do
  if docker cp "$container:/data/caddy/pki/authorities/local/root.crt" "$work/root.crt" 2>/dev/null; then
    break
  fi
  sleep 1
done
if [ ! -s "$work/root.crt" ]; then
  echo "Caddy did not generate its localhost CA" >&2
  exit 1
fi

# Sharing the listener's network namespace keeps the TLS name and CA
# verification the same as the Compose localhost setup.
docker run --rm --network "container:$container" \
  --mount "type=bind,source=$work/root.crt,target=/smoke/root.crt,readonly" \
  "$peer_image" sh -euc '
    apk add -q --no-cache openssl
    openssl version
    for group in X25519MLKEM768 X25519; do
      attempt=0
      while :; do
        if result=$(timeout 8 openssl s_client -connect 127.0.0.1:443 \
          -servername localhost -verify_hostname localhost -verify_return_error \
          -CAfile /smoke/root.crt -tls1_3 -groups "$group" -brief </dev/null 2>&1); then
          break
        fi
        attempt=$((attempt + 1))
        if [ "$attempt" -ge 5 ]; then
          printf "%s\n" "$result" >&2
          exit 1
        fi
        sleep 1
      done
      printf "%s\n" "$result"
      printf "%s\n" "$result" | grep -Fxq "Verification: OK"
      printf "%s\n" "$result" | grep -Eiq "^(Negotiated (TLS1\.3 )?group|Peer Temp Key): $group(, [0-9]+ bits)?$"
    done
  '
