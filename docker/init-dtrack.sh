#!/bin/sh
# Bootstrap Dependency-Track: change default password and provision API key.
# Runs as an init container, writes the API key to a shared volume.
#
# Requires: curl, jq
# Idempotent: safe to run multiple times.
#
# Dependency-Track 4.x no longer exposes existing key material on
# GET /api/v1/team. Only maskedKey is returned for previously-created
# keys. The unmasked key is only returned in the response body of
# PUT /api/v1/team/<uuid>/key.
#
# Idempotence strategy:
# - If /shared/dtrack-api-key already exists, do NOT rotate the key.
#   Instead, best-effort log in, find the team, ensure the required
#   permissions, and exit successfully.
# - If the key file does not exist, rotate/create the init-managed key,
#   write it to /shared/dtrack-api-key, and ensure permissions.
#
# Safety rail:
# If foreign publicIds are present on the Automation team, refuse to rotate
# unless DTRACK_INIT_FORCE_ROTATE=true is set. This prevents silently
# revoking operator-attached integration keys.

set -e

DT_URL="${DEPENDENCY_TRACK_URL:-http://dependency-track-apiserver:8080}"
DT_ADMIN_USER="admin"
DT_DEFAULT_PASS="admin"
DT_NEW_PASS="${DEPENDENCY_TRACK_ADMIN_PASSWORD:-}"
# The password this script used to set when none was given. It is public, so it
# is never set any more: it only recognises an existing install that still has
# it, to keep that install working and to replace the password once
# DEPENDENCY_TRACK_ADMIN_PASSWORD is set (GHSA-69f9-mff2-rqmg).
DT_OLD_DEFAULT_PASS='ArtifactKeeper2026!'
if [ "$DT_NEW_PASS" = "$DT_OLD_DEFAULT_PASS" ]; then
  DT_NEW_PASS=""
fi
DT_TEAM_NAME="Automation"

API_KEY_FILE="/shared/dtrack-api-key"
BOOTSTRAP_MARKER="/shared/.dtrack-bootstrapped"
PUBLIC_ID_MARKER="/shared/.dtrack-publicid"
FORCE_ROTATE="${DTRACK_INIT_FORCE_ROTATE:-false}"

# Owner for the API key file (#2865). This init container runs as root, but
# the backend reads the key as the non-root `artifact` user (UID 1001, GID 0
# — see docker/Dockerfile.backend). A root:root 0600 file on the shared
# volume is unreadable by UID 1001, so the Dependency-Track integration
# fails. Hand the file to the backend UID and keep it owner-only (0600)
# rather than widening the mode to group/world read.
KEY_OWNER="${DTRACK_INIT_KEY_OWNER:-1001:0}"

# Opt-in OSV mirror (#1972). The bundled bootstrap only enables the NVD mirror,
# which matches by CPE, so purl-based application dependencies (Maven, PyPI, npm,
# Go, NuGet, RubyGems, crates.io, Packagist, ...) get few or no findings. OSV
# matches by purl and aggregates GitHub Security Advisories, PyPA, RustSec, Go
# and npm advisories, so enabling it lets application-dependency analysis produce
# real findings. Kept opt-in (default off) because the extra mirror adds
# memory/CPU/Postgres load -- the same reason the bundled DT is opt-in (#1432).
OSV_ENABLED="${DTRACK_INIT_OSV_ENABLED:-false}"
# OSV ecosystems Artifact Keeper hosts that OSV supports, in OSV's own naming.
# Overridable so operators can trim the mirror footprint to the ecosystems they
# actually use.
OSV_ECOSYSTEMS="${DTRACK_INIT_OSV_ECOSYSTEMS:-Maven,PyPI,npm,Go,NuGet,RubyGems,crates.io,Packagist}"

REQUIRED_PERMISSIONS="
BOM_UPLOAD
PROJECT_CREATION_UPLOAD
VIEW_PORTFOLIO
VIEW_VULNERABILITY
PORTFOLIO_MANAGEMENT
VIEW_POLICY_VIOLATION
"

dt_login() {
  curl -sf -X POST "$DT_URL/api/v1/user/login" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -d "username=${DT_ADMIN_USER}&password=$1" 2>/dev/null || true
}

# dt_change_password <current> : set the admin password to DT_NEW_PASS and
# print the HTTP status. Dependency-Track accepts this for any account whose
# current password is right, not only for one it forces to change.
dt_change_password() {
  curl -sf -o /dev/null -w "%{http_code}" \
    -X POST "$DT_URL/api/v1/user/forceChangePassword" \
    -H "Content-Type: application/x-www-form-urlencoded" \
    -d "username=${DT_ADMIN_USER}&password=$1&newPassword=${DT_NEW_PASS}&confirmPassword=${DT_NEW_PASS}" || true
}

ensure_team_permissions() {
  REQUIRED_MODE="${1:-required}"
  echo "[dtrack-init] Granting required permissions to $DT_TEAM_NAME team..."

  for PERM in $REQUIRED_PERMISSIONS; do
    PERM_CODE=$(curl -s -o /tmp/dtrack-permission-response.txt -w "%{http_code}" \
      -X POST "$DT_URL/api/v1/permission/$PERM/team/$TEAM_UUID" \
      -H "Authorization: Bearer $TOKEN")

    case "$PERM_CODE" in
      200|201|204|304|409)
        echo "[dtrack-init]   - $PERM: ensured (HTTP $PERM_CODE)"
        ;;
      *)
        if [ "$REQUIRED_MODE" = "best-effort" ]; then
          echo "[dtrack-init]   WARNING: granting $PERM returned HTTP $PERM_CODE; continuing because API key already exists" >&2
        else
          echo "[dtrack-init]   ERROR: granting $PERM returned HTTP $PERM_CODE" >&2
        fi
        echo "[dtrack-init]   Response:" >&2
        cat /tmp/dtrack-permission-response.txt >&2 || true
        if [ "$REQUIRED_MODE" = "best-effort" ]; then
          continue
        fi
        exit 1
        ;;
    esac
  done
}

# Make the key file readable by the backend and only the backend: owner =
# backend UID (KEY_OWNER), mode 0600. chown needs root; when the script runs
# unprivileged (regression tests) the file is already owned by the writer,
# so only the mode is enforced.
ensure_key_file_access() {
  if [ "$(id -u)" = "0" ]; then
    chown "$KEY_OWNER" "$1"
  fi
  chmod 600 "$1"
}

finish_existing_key_path() {
  # Self-heal deployments whose key file was written root:root 0600 by an
  # earlier version of this script (#2865): fix owner/mode on the existing
  # file without rotating the key.
  ensure_key_file_access "$API_KEY_FILE"
  : > "$BOOTSTRAP_MARKER" 2>/dev/null || true
  echo "[dtrack-init] Existing API key preserved; done"
  exit 0
}

API_KEY_ALREADY_PROVISIONED=false

if [ -f "$API_KEY_FILE" ] && [ -s "$API_KEY_FILE" ]; then
  echo "[dtrack-init] API key already provisioned at $API_KEY_FILE; will best-effort verify team permissions"
  API_KEY_ALREADY_PROVISIONED=true
  if [ "$FORCE_ROTATE" = "true" ]; then
    echo "[dtrack-init] DTRACK_INIT_FORCE_ROTATE=true; existing API key will be rotated"
    API_KEY_ALREADY_PROVISIONED=false
  fi
fi

echo "[dtrack-init] Waiting for Dependency-Track at $DT_URL ..."
for i in $(seq 1 60); do
  if curl -sf "$DT_URL/api/version" > /dev/null 2>&1; then
    break
  fi

  if [ "$API_KEY_ALREADY_PROVISIONED" = "true" ]; then
    echo "[dtrack-init] WARNING: Dependency-Track is not reachable; keeping existing API key and skipping permission verification" >&2
    finish_existing_key_path
  fi

  if [ "$i" -eq 60 ]; then
    echo "[dtrack-init] ERROR: Dependency-Track did not become ready in 5 minutes" >&2
    exit 1
  fi

  sleep 5
done
echo "[dtrack-init] Dependency-Track is up"

# Try login with the configured password first.
TOKEN=""
if [ -n "$DT_NEW_PASS" ]; then
  TOKEN=$(dt_login "$DT_NEW_PASS")
fi

# An install made by an earlier release may still have the old built-in one.
if [ -z "$TOKEN" ]; then
  TOKEN=$(dt_login "$DT_OLD_DEFAULT_PASS")
  if [ -n "$TOKEN" ] && [ -n "$DT_NEW_PASS" ]; then
    CHANGE_RESULT=$(dt_change_password "$DT_OLD_DEFAULT_PASS")
    if [ "$CHANGE_RESULT" = "200" ]; then
      echo "[dtrack-init] Replaced the old built-in admin password with DEPENDENCY_TRACK_ADMIN_PASSWORD"
      TOKEN=$(dt_login "$DT_NEW_PASS")
    else
      echo "[dtrack-init] WARNING: replacing the old built-in admin password returned HTTP $CHANGE_RESULT; it is still in use" >&2
    fi
  elif [ -n "$TOKEN" ]; then
    echo "[dtrack-init] WARNING: Dependency-Track still uses the publicly known admin password of earlier releases. Set DEPENDENCY_TRACK_ADMIN_PASSWORD to a private value and start the stack again to replace it." >&2
  fi
fi

if [ -z "$TOKEN" ] || echo "$TOKEN" | grep -qi "FORCE_PASSWORD_CHANGE"; then
  if [ "$API_KEY_ALREADY_PROVISIONED" = "true" ]; then
    echo "[dtrack-init] WARNING: Could not authenticate with Dependency-Track admin credentials; keeping existing API key and skipping permission verification" >&2
    finish_existing_key_path
  fi

  if [ -z "$DT_NEW_PASS" ]; then
    echo "[dtrack-init] ERROR: DEPENDENCY_TRACK_ADMIN_PASSWORD is not set (or is the old public default). Put a private value in .env, for example the output of: openssl rand -hex 24" >&2
    exit 1
  fi

  echo "[dtrack-init] Changing default admin password..."

  CHANGE_RESULT=$(dt_change_password "$DT_DEFAULT_PASS")

  if [ "$CHANGE_RESULT" != "200" ]; then
    echo "[dtrack-init] WARNING: Password change returned HTTP $CHANGE_RESULT (may already be changed)"
  fi

  TOKEN=$(dt_login "$DT_NEW_PASS")
fi

if [ -z "$TOKEN" ]; then
  if [ "$API_KEY_ALREADY_PROVISIONED" = "true" ]; then
    echo "[dtrack-init] WARNING: Could not authenticate with Dependency-Track; keeping existing API key and skipping permission verification" >&2
    finish_existing_key_path
  fi
  echo "[dtrack-init] ERROR: Could not authenticate with Dependency-Track" >&2
  exit 1
fi

echo "[dtrack-init] Authenticated successfully"

TEAM_JSON=$(curl -sf "$DT_URL/api/v1/team" -H "Authorization: Bearer $TOKEN" || true)

if [ -z "$TEAM_JSON" ]; then
  if [ "$API_KEY_ALREADY_PROVISIONED" = "true" ]; then
    echo "[dtrack-init] WARNING: Could not list teams; keeping existing API key and skipping permission verification" >&2
    finish_existing_key_path
  fi
  echo "[dtrack-init] ERROR: Could not list teams" >&2
  exit 1
fi

TEAM_UUID=$(echo "$TEAM_JSON" | jq -r --arg name "$DT_TEAM_NAME" \
  '.[] | select(.name == $name) | .uuid // empty')

if [ -z "$TEAM_UUID" ]; then
  if [ "$API_KEY_ALREADY_PROVISIONED" = "true" ]; then
    echo "[dtrack-init] WARNING: Could not find $DT_TEAM_NAME team; keeping existing API key and skipping permission verification" >&2
    finish_existing_key_path
  fi
  echo "[dtrack-init] ERROR: Could not find $DT_TEAM_NAME team" >&2
  echo "[dtrack-init] Available teams:" >&2
  echo "$TEAM_JSON" | jq -r '.[].name' 2>/dev/null >&2 || true
  exit 1
fi

echo "[dtrack-init] Found $DT_TEAM_NAME team: $TEAM_UUID"

# If the API key already exists, only ensure permissions and exit.
# This fixes the previous bootstrap bug where the script exited before
# granting permissions on existing deployments.
if [ "$API_KEY_ALREADY_PROVISIONED" = "true" ]; then
  ensure_team_permissions best-effort
  echo "[dtrack-init] Existing API key permissions verified; done"
  finish_existing_key_path
fi

EXISTING_PUBLIC_IDS=$(echo "$TEAM_JSON" | jq -r --arg name "$DT_TEAM_NAME" \
  '.[] | select(.name == $name) | .apiKeys[]?.publicId // empty')

OUR_PUBLIC_ID=""
if [ -s "$PUBLIC_ID_MARKER" ]; then
  OUR_PUBLIC_ID=$(cat "$PUBLIC_ID_MARKER")
fi

if [ -n "$EXISTING_PUBLIC_IDS" ]; then
  if [ -n "$OUR_PUBLIC_ID" ]; then
    FOREIGN_PUBLIC_IDS=$(echo "$EXISTING_PUBLIC_IDS" | grep -Fxv -- "$OUR_PUBLIC_ID" || true)
  else
    FOREIGN_PUBLIC_IDS="$EXISTING_PUBLIC_IDS"
  fi

  if [ -n "$FOREIGN_PUBLIC_IDS" ] && [ "$FORCE_ROTATE" != "true" ]; then
    echo "[dtrack-init] ERROR: refusing to rotate $DT_TEAM_NAME team — foreign API key(s) present:" >&2
    echo "$FOREIGN_PUBLIC_IDS" | sed 's/^/[dtrack-init]   - publicId=/' >&2
    echo "[dtrack-init] These keys were not minted by dtrack-init and may belong to" >&2
    echo "[dtrack-init] external integrations. Silently revoking them would break those" >&2
    echo "[dtrack-init] integrations with no audit trail." >&2
    echo "[dtrack-init] To proceed, EITHER remove the foreign keys via the DT UI" >&2
    echo "[dtrack-init] Administration -> Teams -> $DT_TEAM_NAME -> API Keys" >&2
    echo "[dtrack-init] OR set DTRACK_INIT_FORCE_ROTATE=true to acknowledge revocation." >&2
    exit 2
  fi

  if [ -n "$FOREIGN_PUBLIC_IDS" ]; then
    echo "[dtrack-init] WARNING: DTRACK_INIT_FORCE_ROTATE=true — revoking foreign keys:" >&2
    echo "$FOREIGN_PUBLIC_IDS" | sed 's/^/[dtrack-init]   - publicId=/' >&2
  fi

  echo "[dtrack-init] Rotating existing $DT_TEAM_NAME API keys..."

  echo "$EXISTING_PUBLIC_IDS" | while IFS= read -r PUBLIC_ID; do
    [ -z "$PUBLIC_ID" ] && continue

    DEL_CODE=$(curl -s -o /dev/null -w "%{http_code}" \
      -X DELETE "$DT_URL/api/v1/team/$TEAM_UUID/key/$PUBLIC_ID" \
      -H "Authorization: Bearer $TOKEN")

    case "$DEL_CODE" in
      204|404)
        ;;
      *)
        echo "[dtrack-init] WARNING: DELETE key $PUBLIC_ID returned HTTP $DEL_CODE" >&2
        ;;
    esac
  done
fi

echo "[dtrack-init] Generating new $DT_TEAM_NAME API key..."

KEY_RESP=$(curl -sf -X PUT "$DT_URL/api/v1/team/$TEAM_UUID/key" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" || true)

if [ -z "$KEY_RESP" ]; then
  echo "[dtrack-init] ERROR: PUT /api/v1/team/$TEAM_UUID/key returned empty body" >&2
  exit 1
fi

API_KEY=$(echo "$KEY_RESP" | jq -r '.key // empty')
NEW_PUBLIC_ID=$(echo "$KEY_RESP" | jq -r '.publicId // empty')

if [ -z "$API_KEY" ]; then
  echo "[dtrack-init] ERROR: Could not extract .key from create-key response" >&2
  echo "[dtrack-init] Response length: ${#KEY_RESP} bytes" >&2
  RESP_KEYS=$(echo "$KEY_RESP" | jq -r 'keys // []' 2>/dev/null || echo '<not-json>')
  echo "[dtrack-init] Response top-level keys: $RESP_KEYS" >&2
  exit 1
fi

if [ -z "$NEW_PUBLIC_ID" ]; then
  echo "[dtrack-init] ERROR: Could not extract .publicId from create-key response" >&2
  exit 1
fi

TMP_KEY_FILE="$API_KEY_FILE.tmp"
(
  umask 077
  printf '%s' "$API_KEY" > "$TMP_KEY_FILE"
)
# Set owner + mode on the temp file BEFORE the atomic rename so the key is
# never observable at its final path with the wrong owner or mode (#2865).
ensure_key_file_access "$TMP_KEY_FILE"
mv "$TMP_KEY_FILE" "$API_KEY_FILE"

echo "[dtrack-init] API key written to $API_KEY_FILE (owner $KEY_OWNER, mode 0600)"

TMP_PUBLIC_ID_MARKER="$PUBLIC_ID_MARKER.tmp"
(
  umask 077
  printf '%s' "$NEW_PUBLIC_ID" > "$TMP_PUBLIC_ID_MARKER"
)
chmod 600 "$TMP_PUBLIC_ID_MARKER"
mv "$TMP_PUBLIC_ID_MARKER" "$PUBLIC_ID_MARKER"

ensure_team_permissions

echo "[dtrack-init] Enabling NVD REST API 2.0 mirroring..."

NVD_RESULT=$(curl -sf -o /dev/null -w "%{http_code}" \
  -X POST "$DT_URL/api/v1/configProperty" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"groupName":"vuln-source","propertyName":"nvd.api.enabled","propertyValue":"true"}' || true)

if [ "$NVD_RESULT" = "200" ] || [ "$NVD_RESULT" = "201" ] || [ "$NVD_RESULT" = "204" ]; then
  echo "[dtrack-init] NVD REST API 2.0 mirroring enabled"
else
  echo "[dtrack-init] WARNING: NVD API config returned HTTP $NVD_RESULT (may already be set)"
fi

# Opt-in OSV mirror (#1972). NVD alone matches by CPE and misses purl-based
# language dependencies; OSV matches by purl. In Dependency-Track the
# `google.osv.enabled` config property stores the comma-separated list of
# ecosystems to mirror (empty == OSV disabled), so writing the ecosystem list
# both enables OSV and scopes it to the ecosystems Artifact Keeper hosts.
if [ "$OSV_ENABLED" = "true" ]; then
  echo "[dtrack-init] Enabling OSV mirroring for ecosystems: $OSV_ECOSYSTEMS ..."

  OSV_RESULT=$(curl -sf -o /dev/null -w "%{http_code}" \
    -X POST "$DT_URL/api/v1/configProperty" \
    -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" \
    -d "{\"groupName\":\"vuln-source\",\"propertyName\":\"google.osv.enabled\",\"propertyValue\":\"${OSV_ECOSYSTEMS}\"}" || true)

  if [ "$OSV_RESULT" = "200" ] || [ "$OSV_RESULT" = "201" ] || [ "$OSV_RESULT" = "204" ]; then
    echo "[dtrack-init] OSV mirroring enabled"
  else
    echo "[dtrack-init] WARNING: OSV API config returned HTTP $OSV_RESULT (may already be set)"
  fi
else
  echo "[dtrack-init] OSV mirroring not enabled (set DTRACK_INIT_OSV_ENABLED=true to mirror purl/language advisories; NVD-only misses most language-dependency CVEs -- #1972)"
fi

: > "$BOOTSTRAP_MARKER" 2>/dev/null || true

echo "[dtrack-init] Done"
