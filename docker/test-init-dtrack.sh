#!/bin/bash
# Regression test for docker/init-dtrack.sh (Bug #978 + foreign-key safety
# rail #1041 follow-up).
#
# Spins up a tiny Python mock of Dependency-Track 4.x that mimics the
# documented behavior:
#   - GET  /api/version                      -> {version}
#   - POST /api/v1/user/forceChangePassword  -> 200
#   - POST /api/v1/user/login                -> Bearer JWT (string body)
#   - GET  /api/v1/team                      -> existing teams; the Automation
#                                               team's apiKeys ONLY expose
#                                               .maskedKey (NOT .key)  <-- the bug
#   - DELETE /api/v1/team/<uuid>/key/<pubid> -> 204 (idempotent rotation)
#   - PUT  /api/v1/team/<uuid>/key           -> {"key":"<unmasked>","publicId":"..."}
#   - POST /api/v1/permission/<perm>/team/<uuid> -> 204
#   - POST /api/v1/configProperty            -> 200
#
# Mock state and behavior knobs (env vars passed to mock_dtrack.py):
#   - SEED_FOREIGN_PUBLIC_ID  pre-attach a key with this publicId before
#                             startup, simulating an operator-attached
#                             integration key on the Automation team
#   - FAIL_PUT_KEY_ONCE       if "1", the first PUT /key returns 500 to
#                             exercise the script's negative path
#   - FAIL_LOGIN              if "1", login returns 401
#   - FAIL_PERMISSION_CODE    if set, permission grants return this status
#   - ADMIN_PASSWORD          if set, the mock checks credentials: this is the
#                             admin account's current password, and "admin" is
#                             a fresh install that forces a change first.
#                             Unset, any login succeeds.
#
# This test deliberately uses no test framework other than bash + python3 +
# curl, all of which are already required by the docker image.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INIT_SCRIPT="$SCRIPT_DIR/init-dtrack.sh"

if [ ! -x "$INIT_SCRIPT" ]; then
  echo "FAIL: $INIT_SCRIPT not found or not executable" >&2
  exit 1
fi

WORK_DIR="$(mktemp -d)"
MOCK_PID=""
trap 'rm -rf "$WORK_DIR"; [ -n "$MOCK_PID" ] && kill "$MOCK_PID" 2>/dev/null || true' EXIT

SHARED_DIR="$WORK_DIR/shared"
mkdir -p "$SHARED_DIR"

# Pick an ephemeral port for the mock server.
MOCK_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
MOCK_URL="http://127.0.0.1:$MOCK_PORT"

# The unmasked key the mock will return from PUT /api/v1/team/<uuid>/key.
# A passing test must end up with this exact value at the API key file path.
EXPECTED_KEY="odt_TEST_FAKE_DO_NOT_USE_AUTOMATION"
MASKED_KEY="odt_********ECRET"  # what GET /team would expose (the broken path)
TEST_ADMIN_PASSWORD="test-operator-password"
# The admin password the compose files and init-dtrack.sh used to fall back to.
OLD_DEFAULT_PASSWORD='ArtifactKeeper2026!'
REQUIRED_PERMISSIONS=(
  BOM_UPLOAD
  PROJECT_CREATION_UPLOAD
  VIEW_PORTFOLIO
  VIEW_VULNERABILITY
  PORTFOLIO_MANAGEMENT
  VIEW_POLICY_VIOLATION
)

cat > "$WORK_DIR/mock_dtrack.py" <<PYEOF
import json, os, sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

EXPECTED_KEY = os.environ["EXPECTED_KEY"]
MASKED_KEY   = os.environ["MASKED_KEY"]
TEAM_UUID    = "11111111-2222-3333-4444-555555555555"

# Optional pre-seeded foreign key (an operator-attached integration key).
# Tests that exercise the refuse-to-rotate guard set this; happy-path tests
# leave it unset so the team starts empty (matches a fresh DT install).
SEED_FOREIGN = os.environ.get("SEED_FOREIGN_PUBLIC_ID", "").strip()

# Negative-path knob: if "1", the first PUT /key returns HTTP 500 so the
# init script's error branch can be exercised without random fault injection.
FAIL_PUT_KEY_ONCE = os.environ.get("FAIL_PUT_KEY_ONCE", "0") == "1"
FAIL_LOGIN = os.environ.get("FAIL_LOGIN", "0") == "1"
FAIL_PERMISSION_CODE = os.environ.get("FAIL_PERMISSION_CODE", "").strip()
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")

state = {
    "keys": ([{"publicId": SEED_FOREIGN, "maskedKey": MASKED_KEY}]
             if SEED_FOREIGN else []),
    "put_key_count": 0,
    "password": ADMIN_PASSWORD,
    "force_change": ADMIN_PASSWORD == "admin",
    "put_key_failed_once": False,
    # Set of permission names granted to the Automation team. Tracks the
    # exact calls the script makes against POST /api/v1/permission/.../team/...
    # so regression tests can assert the grants happen on both the cold
    # mint path and the warm-restart fast path (#1530).
    "granted_permissions": set(),
}
KEY_LOG = os.environ["KEY_LOG"]
PERM_LOG = os.environ["PERM_LOG"]
# Every POST /api/v1/configProperty body is appended here (one JSON object per
# line) so tests can assert which vuln-source mirrors the script enabled
# (NVD always; OSV only when DTRACK_INIT_OSV_ENABLED=true -- #1972).
CONFIG_LOG = os.environ["CONFIG_LOG"]

class H(BaseHTTPRequestHandler):
    def log_message(self, *a, **k):
        pass  # quiet

    def _send(self, code, body=b"", ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def do_GET(self):
        if self.path == "/api/version":
            return self._send(200, b'{"version":"4.11.0"}')
        if self.path == "/mock/password":
            return self._send(200, state["password"].encode(), ctype="text/plain")
        if self.path == "/api/v1/team":
            teams = [{
                "uuid": TEAM_UUID,
                "name": "Automation",
                # DT 4.x: existing keys only expose maskedKey, not key
                "apiKeys": [{"publicId": k["publicId"],
                             "maskedKey": k["maskedKey"]} for k in state["keys"]],
            }]
            return self._send(200, json.dumps(teams).encode())
        return self._send(404)

    def do_POST(self):
        body = self._read_body()
        form = dict(parse_qsl(body.decode("utf-8", "replace")))
        if self.path == "/api/v1/user/forceChangePassword":
            # DT 4.14: accepts any account whose current password is right,
            # whether or not a change is being forced.
            if ADMIN_PASSWORD:
                if form.get("password") != state["password"]:
                    return self._send(401)
                state["password"] = form.get("newPassword", "")
                state["force_change"] = False
            return self._send(200)
        if self.path == "/api/v1/user/login":
            if FAIL_LOGIN:
                return self._send(401)
            if ADMIN_PASSWORD and (state["force_change"]
                                   or form.get("password") != state["password"]):
                return self._send(401)
            # DT login returns a bare JWT string, not JSON.
            return self._send(200, b"eyJhbGciOiJIUzI1NiJ9.mockjwt.signature",
                              ctype="text/plain")
        if self.path == "/api/v1/configProperty":
            try:
                with open(CONFIG_LOG, "a") as f:
                    f.write(body.decode("utf-8", "replace") + "\n")
            except Exception:
                pass
            return self._send(200)
        if (self.path.startswith(f"/api/v1/permission/")
                and self.path.endswith(f"/team/{TEAM_UUID}")):
            perm = self.path.split("/")[4]
            already_granted = perm in state["granted_permissions"]
            state["granted_permissions"].add(perm)
            with open(PERM_LOG, "a") as f:
                f.write(self.path + "\n")
            if FAIL_PERMISSION_CODE:
                return self._send(int(FAIL_PERMISSION_CODE), b'{"error":"injected permission failure"}')
            return self._send(304 if already_granted else 204)
        return self._send(404)

    def do_PUT(self):
        if self.path == f"/api/v1/team/{TEAM_UUID}/key":
            # Negative-path injection: fail the first call, then recover.
            if FAIL_PUT_KEY_ONCE and not state["put_key_failed_once"]:
                state["put_key_failed_once"] = True
                return self._send(500, b'{"error":"injected failure"}')
            # DT 4.11.x: PUT returns the unmasked key once. Status pinned to
            # 201 to match the implementation contract.
            state["put_key_count"] += 1
            n = state["put_key_count"]
            unmasked = f"{EXPECTED_KEY}_run{n}"
            new = {"publicId": f"newpub{n}",
                   "maskedKey": f"odt_********KEY{n}",
                   "key": unmasked}
            state["keys"].append({"publicId": new["publicId"],
                                  "maskedKey": new["maskedKey"]})
            with open(KEY_LOG, "a") as f:
                f.write(unmasked + "\n")
            return self._send(201, json.dumps(new).encode())
        return self._send(404)

    def do_DELETE(self):
        # DELETE /api/v1/team/<uuid>/key/<publicId>  -> 204
        prefix = f"/api/v1/team/{TEAM_UUID}/key/"
        if self.path.startswith(prefix):
            pid = self.path[len(prefix):]
            state["keys"] = [k for k in state["keys"] if k["publicId"] != pid]
            return self._send(204)
        return self._send(404)

port = int(sys.argv[1])
HTTPServer(("127.0.0.1", port), H).serve_forever()
PYEOF

KEY_LOG="$WORK_DIR/keys.log"
: > "$KEY_LOG"

PERM_LOG="$WORK_DIR/perms.log"
: > "$PERM_LOG"

CONFIG_LOG="$WORK_DIR/config.log"
: > "$CONFIG_LOG"

# start_mock <var=value>... — (re)launch the mock with the given env overrides.
# Tests that need to inject foreign keys or fault-injection knobs restart
# the mock between phases; a fresh server discards the previous state.
start_mock() {
  if [ -n "$MOCK_PID" ]; then
    kill "$MOCK_PID" 2>/dev/null || true
    wait "$MOCK_PID" 2>/dev/null || true
    MOCK_PID=""
  fi
  # Use `env` rather than inline VAR=val so positional args of the form
  # KEY=val passed by callers are honored as env assignments. The shell
  # only treats inline VAR=val as an env override when it appears literally
  # at the start of a command — not when it arrives via "$@" expansion.
  env EXPECTED_KEY="$EXPECTED_KEY" MASKED_KEY="$MASKED_KEY" KEY_LOG="$KEY_LOG" PERM_LOG="$PERM_LOG" CONFIG_LOG="$CONFIG_LOG" \
    "$@" \
    python3 "$WORK_DIR/mock_dtrack.py" "$MOCK_PORT" >>"$WORK_DIR/mock.log" 2>&1 &
  MOCK_PID=$!
  for i in $(seq 1 50); do
    if curl -sf "$MOCK_URL/api/version" >/dev/null 2>&1; then return 0; fi
    sleep 0.1
  done
  echo "FAIL: mock DT did not become ready" >&2
  cat "$WORK_DIR/mock.log" >&2
  exit 1
}

start_mock

# Run the init script against the mock. We rewrite the hard-coded
# /shared/dtrack-api-key path on the fly so the test doesn't need root.
SANDBOXED="$WORK_DIR/init-dtrack.sh"
sed "s|/shared/|$SHARED_DIR/|g" "$INIT_SCRIPT" > "$SANDBOXED"
chmod +x "$SANDBOXED"

run_init() {
  local out_prefix="$1"; shift
  set +e
  DEPENDENCY_TRACK_URL="$MOCK_URL" \
  DEPENDENCY_TRACK_ADMIN_PASSWORD="$TEST_ADMIN_PASSWORD" "$@" \
    "$SANDBOXED" > "$WORK_DIR/${out_prefix}.out" 2> "$WORK_DIR/${out_prefix}.err"
  local rc=$?
  set -e
  echo "$rc"
}

KEY_FILE="$SHARED_DIR/dtrack-api-key"
PUBLIC_ID_MARKER="$SHARED_DIR/.dtrack-publicid"

# Portable permission probe (GNU and BSD stat disagree on flags; python3 is
# already a hard dependency of this test).
file_mode() {
  python3 -c 'import os,sys; print(format(os.stat(sys.argv[1]).st_mode & 0o777, "03o"))' "$1"
}

fail() {
  echo "FAIL: $1" >&2
  for f in init init2 init2_permrepair init2_force init2_authfail init2_permfail init2_unreachable init3 init4 init5 init6 init7 init8 init9 init10 init11 init12 init13 init14 init15; do
    if [ -f "$WORK_DIR/${f}.out" ] || [ -f "$WORK_DIR/${f}.err" ]; then
      echo "--- ${f} stdout ---" >&2; cat "$WORK_DIR/${f}.out" >&2 || true
      echo "--- ${f} stderr ---" >&2; cat "$WORK_DIR/${f}.err" >&2 || true
    fi
  done
  echo "--- mock log ---"   >&2; cat "$WORK_DIR/mock.log" >&2 || true
  exit 1
}

# ─────────────────────────────────────────────────────────────────────────────
# Phase 1: cold start (clean DT, empty volume)
# ─────────────────────────────────────────────────────────────────────────────
INIT_RC=$(run_init init)
[ "$INIT_RC" -eq 0 ] || fail "Phase 1 cold start exited $INIT_RC (expected 0)"
[ -s "$KEY_FILE" ]    || fail "Phase 1: $KEY_FILE missing or empty"
FIRST_KEY="$(tr -d '\n' < "$KEY_FILE")"
EXPECTED_FIRST="${EXPECTED_KEY}_run1"
[ "$FIRST_KEY" = "$EXPECTED_FIRST" ] || \
  fail "Phase 1: API key file '$FIRST_KEY' != expected '$EXPECTED_FIRST'"
# #2865: the key file must be owner-only (0600). In the container the script
# additionally chowns it to the backend UID (1001:0); running unprivileged
# here the chown branch is skipped (the writer already owns the file), but
# the mode contract is asserted exactly.
KEY_MODE="$(file_mode "$KEY_FILE")"
[ "$KEY_MODE" = "600" ] || \
  fail "Phase 1: key file mode $KEY_MODE != 600"
[ -s "$PUBLIC_ID_MARKER" ] || fail "Phase 1: $PUBLIC_ID_MARKER missing — ownership not recorded"
OUR_PUBLIC_ID="$(cat "$PUBLIC_ID_MARKER")"
[ "$OUR_PUBLIC_ID" = "newpub1" ] || \
  fail "Phase 1: publicId marker '$OUR_PUBLIC_ID' != expected 'newpub1'"

# Phase 1 must grant all required DT permissions to the Automation team
# (#1472, #1530). Without these the team holds a valid key but every
# PUT /api/v1/project from the scan pipeline returns 403.
for PERM in "${REQUIRED_PERMISSIONS[@]}"; do
  grep -qx "/api/v1/permission/$PERM/team/11111111-2222-3333-4444-555555555555" "$PERM_LOG" || \
    fail "Phase 1: permission $PERM was not granted (mock POST log: $(tr '\n' ' ' < "$PERM_LOG"))"
done

# Phase 1 must enable the NVD mirror on cold start...
grep -q '"propertyName":"nvd.api.enabled".*"propertyValue":"true"' "$CONFIG_LOG" || \
  fail "Phase 1: NVD mirror (nvd.api.enabled) was not enabled (config log: $(tr '\n' ' ' < "$CONFIG_LOG"))"
# ...but must NOT enable OSV unless the operator opts in (#1972). OSV is an
# additional continuous mirror with a real resource footprint, so default off.
if grep -q 'google.osv.enabled' "$CONFIG_LOG"; then
  fail "Phase 1: OSV mirror was enabled without DTRACK_INIT_OSV_ENABLED (config log: $(tr '\n' ' ' < "$CONFIG_LOG"))"
fi

# ─────────────────────────────────────────────────────────────────────────────
# Phase 2: warm restart — must NOT re-hit PUT /key, but must grant permissions
# ─────────────────────────────────────────────────────────────────────────────
INIT_RC2=$(run_init init2)
[ "$INIT_RC2" -eq 0 ] || fail "Phase 2 warm restart exited $INIT_RC2 (expected 0)"
[ -s "$KEY_FILE" ]    || fail "Phase 2: $KEY_FILE missing after warm restart"

# Behavioral assertion: mock saw exactly one PUT /key total.
PUT_COUNT_AFTER_WARM=$(wc -l < "$KEY_LOG" | tr -d ' ')
[ "$PUT_COUNT_AFTER_WARM" -eq 1 ] || \
  fail "Phase 2: warm restart hit PUT /key (count=${PUT_COUNT_AFTER_WARM}, expected 1)"

grep -q 'already provisioned' "$WORK_DIR/init2.out" || \
  fail "Phase 2: warm restart did not emit 'already provisioned' log"

# Regression for #1530: the warm-restart fast path MUST still grant the
# required permissions so deployments that minted a key with a
# pre-#1511 build self-repair on next restart. Before this fix the
# warm-restart took an `exit 0` early branch and skipped permission grants
# entirely, so the AK <-> DT integration stayed broken indefinitely.
#
# The mock returns 304 on a re-grant and the script accepts both 200 and
# 304 as success. We assert each required POST path appears twice: once
# from Phase 1 and once from Phase 2.
PERM_COUNT_AFTER_WARM=$(wc -l < "$PERM_LOG" | tr -d ' ')
[ "$PERM_COUNT_AFTER_WARM" -eq 12 ] || \
  fail "Phase 2: warm restart did not re-apply permission grants (POST count=${PERM_COUNT_AFTER_WARM}, expected 12)"
for PERM in "${REQUIRED_PERMISSIONS[@]}"; do
  COUNT=$(grep -xc "/api/v1/permission/$PERM/team/11111111-2222-3333-4444-555555555555" "$PERM_LOG" || true)
  [ "$COUNT" -eq 2 ] || \
    fail "Phase 2: permission $PERM was granted $COUNT times (expected 2)"
done

# #2865 self-heal: a warm restart must repair drifted permissions on an
# existing key file WITHOUT rotating the key. Deployments that minted the key
# with a pre-fix init (wrong owner/mode) get corrected on the next restart.
chmod 644 "$KEY_FILE"
KEY_BEFORE_REPAIR="$(tr -d '\n' < "$KEY_FILE")"
PUT_COUNT_BEFORE_REPAIR=$(wc -l < "$KEY_LOG" | tr -d ' ')
INIT_RC2_REPAIR=$(run_init init2_permrepair)
[ "$INIT_RC2_REPAIR" -eq 0 ] || \
  fail "Phase 2 perm repair: warm restart exited $INIT_RC2_REPAIR (expected 0)"
KEY_MODE_AFTER_REPAIR="$(file_mode "$KEY_FILE")"
[ "$KEY_MODE_AFTER_REPAIR" = "600" ] || \
  fail "Phase 2 perm repair: key file mode $KEY_MODE_AFTER_REPAIR != 600 after warm restart"
KEY_AFTER_REPAIR="$(tr -d '\n' < "$KEY_FILE")"
[ "$KEY_AFTER_REPAIR" = "$KEY_BEFORE_REPAIR" ] || \
  fail "Phase 2 perm repair: warm restart rotated the key while repairing permissions"
PUT_COUNT_AFTER_REPAIR=$(wc -l < "$KEY_LOG" | tr -d ' ')
[ "$PUT_COUNT_AFTER_REPAIR" -eq "$PUT_COUNT_BEFORE_REPAIR" ] || \
  fail "Phase 2 perm repair: warm restart minted a key unexpectedly"

# Explicit forced rotation must override the existing-key warm path. This is
# the operator recovery path when /shared/dtrack-api-key is stale or revoked:
# preserving that key would keep the backend on HTTP 401 forever.
PUT_COUNT_BEFORE_EXISTING_FORCE=$(wc -l < "$KEY_LOG" | tr -d ' ')
KEY_BEFORE_EXISTING_FORCE="$(tr -d '\n' < "$KEY_FILE")"
INIT_RC2_FORCE=$(run_init init2_force env DTRACK_INIT_FORCE_ROTATE=true)
[ "$INIT_RC2_FORCE" -eq 0 ] || \
  fail "Phase 2 forced rotation with existing key exited $INIT_RC2_FORCE (expected 0)"
PUT_COUNT_AFTER_EXISTING_FORCE=$(wc -l < "$KEY_LOG" | tr -d ' ')
DELTA_EXISTING_FORCE=$((PUT_COUNT_AFTER_EXISTING_FORCE - PUT_COUNT_BEFORE_EXISTING_FORCE))
[ "$DELTA_EXISTING_FORCE" -eq 1 ] || \
  fail "Phase 2 forced rotation with existing key minted $DELTA_EXISTING_FORCE keys (expected exactly 1)"
KEY_AFTER_EXISTING_FORCE="$(tr -d '\n' < "$KEY_FILE")"
[ "$KEY_AFTER_EXISTING_FORCE" != "$KEY_BEFORE_EXISTING_FORCE" ] || \
  fail "Phase 2 forced rotation with existing key preserved the stale key"
grep -q 'DTRACK_INIT_FORCE_ROTATE=true' "$WORK_DIR/init2_force.out" || \
  fail "Phase 2 forced rotation with existing key did not log FORCE_ROTATE"

# ─────────────────────────────────────────────────────────────────────────────
# Phase 3: cold-start rotation (operator deleted just the API key file)
# Marker file persists, so init recognizes its own publicId and rotates safely.
# ─────────────────────────────────────────────────────────────────────────────
rm -f "$KEY_FILE"
INIT_RC3=$(run_init init3)
[ "$INIT_RC3" -eq 0 ] || fail "Phase 3 cold-start rerun exited $INIT_RC3 (expected 0)"
[ -s "$KEY_FILE" ]    || fail "Phase 3: $KEY_FILE missing after cold-start rerun"
SECOND_KEY="$(tr -d '\n' < "$KEY_FILE")"
[ "$SECOND_KEY" != "$FIRST_KEY" ] || \
  fail "Phase 3: rotation did not fire (second key '$SECOND_KEY' equals first)"
PUT_COUNT=$(wc -l < "$KEY_LOG" | tr -d ' ')
[ "$PUT_COUNT" -ge 2 ] || \
  fail "Phase 3: expected PUT /key >=2 across runs, mock saw $PUT_COUNT"
echo "[test] rotation path fired: ${FIRST_KEY} -> ${SECOND_KEY} (PUT /key count=${PUT_COUNT})"

# ─────────────────────────────────────────────────────────────────────────────
# Phase 4: foreign-key safety rail — refuse to rotate by default
# Wipe the volume to simulate fresh PVC, then pre-seed a foreign integration
# key on the team. Init must REFUSE to rotate (exit 2) and the foreign key
# must still exist on the team after the refusal.
# ─────────────────────────────────────────────────────────────────────────────
rm -f "$KEY_FILE" "$PUBLIC_ID_MARKER" "$SHARED_DIR/.dtrack-bootstrapped"
start_mock SEED_FOREIGN_PUBLIC_ID="operator-integration-key-001"

INIT_RC4=$(run_init init4)
[ "$INIT_RC4" -eq 2 ] || \
  fail "Phase 4: foreign-key present, expected refusal (exit 2), got $INIT_RC4"
[ ! -f "$KEY_FILE" ] || \
  fail "Phase 4: refusal still wrote $KEY_FILE — partial provisioning leaked"
grep -q 'refusing to rotate' "$WORK_DIR/init4.err" || \
  fail "Phase 4: refusal did not emit 'refusing to rotate' diagnostic"
grep -q 'operator-integration-key-001' "$WORK_DIR/init4.err" || \
  fail "Phase 4: refusal did not name the foreign publicId in stderr"

# Verify the foreign key was NOT deleted from the team.
TEAM_AFTER=$(curl -sf "$MOCK_URL/api/v1/team")
echo "$TEAM_AFTER" | jq -e '.[] | select(.name=="Automation") | .apiKeys[] | select(.publicId=="operator-integration-key-001")' >/dev/null || \
  fail "Phase 4: foreign key was silently revoked despite refusal"

# ─────────────────────────────────────────────────────────────────────────────
# Phase 5: foreign-key override path — DTRACK_INIT_FORCE_ROTATE=true
# Same setup as Phase 4 but operator explicitly acknowledges revocation.
# Init must succeed, the foreign key must be deleted, and a WARNING must
# name the revoked publicId so the rotation is auditable.
# ─────────────────────────────────────────────────────────────────────────────
PUT_COUNT_BEFORE_FORCE=$(wc -l < "$KEY_LOG" | tr -d ' ')
INIT_RC5=$(run_init init5 env DTRACK_INIT_FORCE_ROTATE=true)
[ "$INIT_RC5" -eq 0 ] || \
  fail "Phase 5: FORCE_ROTATE=true expected to succeed, got $INIT_RC5"
[ -s "$KEY_FILE" ]    || fail "Phase 5: $KEY_FILE missing after forced rotate"
grep -q 'DTRACK_INIT_FORCE_ROTATE=true' "$WORK_DIR/init5.err" || \
  fail "Phase 5: forced rotation did not emit acknowledgment WARNING"
grep -q 'operator-integration-key-001' "$WORK_DIR/init5.err" || \
  fail "Phase 5: forced rotation did not name the revoked foreign publicId"

# Mint count must advance by exactly 1 — a future bug that double-mints
# under FORCE_ROTATE (e.g. retry-on-error that doesn't check the prior
# attempt) would leak an extra orphaned key. KEY_LOG is mock-side and
# survives the restart in start_mock (append-mode).
PUT_COUNT_AFTER_FORCE=$(wc -l < "$KEY_LOG" | tr -d ' ')
DELTA=$((PUT_COUNT_AFTER_FORCE - PUT_COUNT_BEFORE_FORCE))
[ "$DELTA" -eq 1 ] || \
  fail "Phase 5: FORCE_ROTATE minted $DELTA keys (expected exactly 1)"

# Foreign key must be gone now.
TEAM_AFTER_FORCE=$(curl -sf "$MOCK_URL/api/v1/team")
if echo "$TEAM_AFTER_FORCE" | jq -e '.[] | select(.name=="Automation") | .apiKeys[] | select(.publicId=="operator-integration-key-001")' >/dev/null; then
  fail "Phase 5: foreign key persisted after FORCE_ROTATE — revocation did not fire"
fi

# Warm restart must preserve the old startup guarantee: if the existing key
# is present, Dependency-Track admin auth or transient permission failures
# should warn and exit 0 rather than blocking the dependent container.
start_mock FAIL_LOGIN=1
PUT_COUNT_BEFORE_AUTH_FAIL=$(wc -l < "$KEY_LOG" | tr -d ' ')
INIT_RC2_AUTH_FAIL=$(run_init init2_authfail)
[ "$INIT_RC2_AUTH_FAIL" -eq 0 ] || \
  fail "Phase 2 auth failure: existing-key path exited $INIT_RC2_AUTH_FAIL (expected 0)"
grep -q 'WARNING: Could not authenticate' "$WORK_DIR/init2_authfail.err" || \
  fail "Phase 2 auth failure: missing best-effort warning"
PUT_COUNT_AFTER_AUTH_FAIL=$(wc -l < "$KEY_LOG" | tr -d ' ')
[ "$PUT_COUNT_AFTER_AUTH_FAIL" -eq "$PUT_COUNT_BEFORE_AUTH_FAIL" ] || \
  fail "Phase 2 auth failure: warm path minted a key unexpectedly"

start_mock FAIL_PERMISSION_CODE=503
PUT_COUNT_BEFORE_PERM_FAIL=$(wc -l < "$KEY_LOG" | tr -d ' ')
INIT_RC2_PERM_FAIL=$(run_init init2_permfail)
[ "$INIT_RC2_PERM_FAIL" -eq 0 ] || \
  fail "Phase 2 permission failure: existing-key path exited $INIT_RC2_PERM_FAIL (expected 0)"
grep -q 'WARNING: granting BOM_UPLOAD returned HTTP 503' "$WORK_DIR/init2_permfail.err" || \
  fail "Phase 2 permission failure: missing best-effort permission warning"
PUT_COUNT_AFTER_PERM_FAIL=$(wc -l < "$KEY_LOG" | tr -d ' ')
[ "$PUT_COUNT_AFTER_PERM_FAIL" -eq "$PUT_COUNT_BEFORE_PERM_FAIL" ] || \
  fail "Phase 2 permission failure: warm path minted a key unexpectedly"

kill "$MOCK_PID" 2>/dev/null || true
wait "$MOCK_PID" 2>/dev/null || true
MOCK_PID=""
PUT_COUNT_BEFORE_UNREACHABLE=$(wc -l < "$KEY_LOG" | tr -d ' ')
INIT_RC2_UNREACHABLE=$(run_init init2_unreachable)
[ "$INIT_RC2_UNREACHABLE" -eq 0 ] || \
  fail "Phase 2 unreachable DT: existing-key path exited $INIT_RC2_UNREACHABLE (expected 0)"
grep -q 'WARNING: Dependency-Track is not reachable' "$WORK_DIR/init2_unreachable.err" || \
  fail "Phase 2 unreachable DT: missing best-effort readiness warning"
PUT_COUNT_AFTER_UNREACHABLE=$(wc -l < "$KEY_LOG" | tr -d ' ')
[ "$PUT_COUNT_AFTER_UNREACHABLE" -eq "$PUT_COUNT_BEFORE_UNREACHABLE" ] || \
  fail "Phase 2 unreachable DT: warm path minted a key unexpectedly"

# ─────────────────────────────────────────────────────────────────────────────
# Phase 6: negative path — PUT /key returns 500
# Wipe state, restart mock with fault injection, init must fail loudly and
# leave no half-written API key file behind.
# ─────────────────────────────────────────────────────────────────────────────
rm -f "$KEY_FILE" "$PUBLIC_ID_MARKER" "$SHARED_DIR/.dtrack-bootstrapped"
: > "$KEY_LOG"
start_mock FAIL_PUT_KEY_ONCE=1

INIT_RC6=$(run_init init6)
[ "$INIT_RC6" -ne 0 ] || \
  fail "Phase 6: PUT /key 500 should fail init, got exit 0"
[ ! -f "$KEY_FILE" ] || \
  fail "Phase 6: failed init left a half-written $KEY_FILE on disk"
[ ! -f "$KEY_FILE.tmp" ] || \
  fail "Phase 6: failed init left a stale $KEY_FILE.tmp on disk"

# ─────────────────────────────────────────────────────────────────────────────
# Phase 7: OSV opt-in (#1972) — DTRACK_INIT_OSV_ENABLED=true on a cold start
# enables the OSV mirror scoped to the configured ecosystems, in addition to
# NVD. Without this, DT only mirrors NVD (CPE matching) and finds no CVEs for
# purl-based language dependencies.
# ─────────────────────────────────────────────────────────────────────────────
rm -f "$KEY_FILE" "$PUBLIC_ID_MARKER" "$SHARED_DIR/.dtrack-bootstrapped"
: > "$KEY_LOG"
: > "$CONFIG_LOG"
start_mock

INIT_RC7=$(run_init init7 env DTRACK_INIT_OSV_ENABLED=true)
[ "$INIT_RC7" -eq 0 ] || fail "Phase 7: OSV opt-in cold start exited $INIT_RC7 (expected 0)"
# NVD still enabled alongside OSV.
grep -q '"propertyName":"nvd.api.enabled".*"propertyValue":"true"' "$CONFIG_LOG" || \
  fail "Phase 7: NVD mirror not enabled under OSV opt-in (config log: $(tr '\n' ' ' < "$CONFIG_LOG"))"
# OSV enabled with the default ecosystem list (comma-separated purl ecosystems).
grep -q '"propertyName":"google.osv.enabled"' "$CONFIG_LOG" || \
  fail "Phase 7: OSV mirror (google.osv.enabled) was not enabled with DTRACK_INIT_OSV_ENABLED=true (config log: $(tr '\n' ' ' < "$CONFIG_LOG"))"
for ECO in Maven PyPI npm Go NuGet RubyGems crates.io Packagist; do
  grep "google.osv.enabled" "$CONFIG_LOG" | grep -q "$ECO" || \
    fail "Phase 7: OSV ecosystem '$ECO' missing from google.osv.enabled value (config log: $(tr '\n' ' ' < "$CONFIG_LOG"))"
done

# Phase 8: custom ecosystem list is honored (operators can trim the footprint).
rm -f "$KEY_FILE" "$PUBLIC_ID_MARKER" "$SHARED_DIR/.dtrack-bootstrapped"
: > "$KEY_LOG"
: > "$CONFIG_LOG"
start_mock
INIT_RC8=$(run_init init8 env DTRACK_INIT_OSV_ENABLED=true DTRACK_INIT_OSV_ECOSYSTEMS=PyPI,npm)
[ "$INIT_RC8" -eq 0 ] || fail "Phase 8: custom OSV ecosystem list exited $INIT_RC8 (expected 0)"
OSV_LINE="$(grep 'google.osv.enabled' "$CONFIG_LOG")"
echo "$OSV_LINE" | grep -q '"propertyValue":"PyPI,npm"' || \
  fail "Phase 8: DTRACK_INIT_OSV_ECOSYSTEMS override not honored (got: $OSV_LINE)"

# ─────────────────────────────────────────────────────────────────────────────
# Admin password (GHSA-69f9-mff2-rqmg): there is no built-in password any more.
# A fresh install needs DEPENDENCY_TRACK_ADMIN_PASSWORD; an install that still
# has the old built-in one keeps working, and setting the variable replaces it.
# ─────────────────────────────────────────────────────────────────────────────
admin_password() { curl -sf "$MOCK_URL/mock/password"; }
reset_volume() {
  rm -f "$KEY_FILE" "$PUBLIC_ID_MARKER" "$SHARED_DIR/.dtrack-bootstrapped"
  : > "$KEY_LOG"
  : > "$PERM_LOG"
}

# Phase 9: fresh install, no password (or the old built-in one, spelled out).
# The init must refuse and leave Dependency-Track as it was.
for GIVEN in "" "$OLD_DEFAULT_PASSWORD"; do
  reset_volume
  start_mock ADMIN_PASSWORD=admin
  INIT_RC9=$(run_init init9 env DEPENDENCY_TRACK_ADMIN_PASSWORD="$GIVEN")
  [ "$INIT_RC9" -ne 0 ] || fail "Phase 9: fresh install without its own password (given '$GIVEN') succeeded"
  grep -q 'DEPENDENCY_TRACK_ADMIN_PASSWORD' "$WORK_DIR/init9.err" || \
    fail "Phase 9: the error does not name DEPENDENCY_TRACK_ADMIN_PASSWORD"
  [ "$(admin_password)" = "admin" ] || fail "Phase 9: the admin password was changed to '$(admin_password)'"
  [ ! -f "$KEY_FILE" ] || fail "Phase 9: an API key was provisioned"
done

# Phase 10: fresh install with a password.
reset_volume
start_mock ADMIN_PASSWORD=admin
INIT_RC10=$(run_init init10)
[ "$INIT_RC10" -eq 0 ] || fail "Phase 10: fresh install exited $INIT_RC10 (expected 0)"
[ "$(admin_password)" = "$TEST_ADMIN_PASSWORD" ] || fail "Phase 10: admin password is '$(admin_password)'"
[ -s "$KEY_FILE" ] || fail "Phase 10: no API key provisioned"

# Phase 11: upgraded install that never set the variable. Nothing breaks: the
# key and the password stay, permissions are still repaired, and it warns.
KEY_BEFORE="$(cat "$KEY_FILE")"
: > "$PERM_LOG"
start_mock ADMIN_PASSWORD="$OLD_DEFAULT_PASSWORD"
INIT_RC11=$(run_init init11 env DEPENDENCY_TRACK_ADMIN_PASSWORD=)
[ "$INIT_RC11" -eq 0 ] || fail "Phase 11: upgrade without the variable exited $INIT_RC11 (expected 0)"
[ "$(cat "$KEY_FILE")" = "$KEY_BEFORE" ] || fail "Phase 11: the API key changed"
[ "$(admin_password)" = "$OLD_DEFAULT_PASSWORD" ] || fail "Phase 11: the admin password changed without the operator asking"
[ "$(wc -l < "$PERM_LOG" | tr -d ' ')" -eq "${#REQUIRED_PERMISSIONS[@]}" ] || fail "Phase 11: permissions were not verified"
grep -q 'WARNING.*DEPENDENCY_TRACK_ADMIN_PASSWORD' "$WORK_DIR/init11.err" || \
  fail "Phase 11: no warning that names DEPENDENCY_TRACK_ADMIN_PASSWORD"

# Phase 12: the same install with a key rotation requested still completes.
INIT_RC12=$(run_init init12 env DEPENDENCY_TRACK_ADMIN_PASSWORD= DTRACK_INIT_FORCE_ROTATE=true)
[ "$INIT_RC12" -eq 0 ] || fail "Phase 12: forced rotation on an upgraded install exited $INIT_RC12 (expected 0)"

# Phase 13: the operator sets the variable. The old password is replaced and
# the API key the backend uses is untouched.
KEY_BEFORE="$(cat "$KEY_FILE")"
start_mock ADMIN_PASSWORD="$OLD_DEFAULT_PASSWORD"
INIT_RC13=$(run_init init13)
[ "$INIT_RC13" -eq 0 ] || fail "Phase 13: password replacement exited $INIT_RC13 (expected 0)"
[ "$(admin_password)" = "$TEST_ADMIN_PASSWORD" ] || fail "Phase 13: admin password is still '$(admin_password)'"
[ "$(cat "$KEY_FILE")" = "$KEY_BEFORE" ] || fail "Phase 13: the API key changed"

# Phase 14: running again with the variable set changes nothing.
INIT_RC14=$(run_init init14)
[ "$INIT_RC14" -eq 0 ] || fail "Phase 14: rerun exited $INIT_RC14 (expected 0)"
[ "$(admin_password)" = "$TEST_ADMIN_PASSWORD" ] || fail "Phase 14: admin password is '$(admin_password)'"

# Phase 15: a password the operator chose in the Dependency-Track UI is never
# replaced, whatever the variable says.
start_mock ADMIN_PASSWORD=chosen-in-the-ui
INIT_RC15=$(run_init init15)
[ "$INIT_RC15" -eq 0 ] || fail "Phase 15: existing install exited $INIT_RC15 (expected 0)"
[ "$(admin_password)" = "chosen-in-the-ui" ] || fail "Phase 15: the operator's password was replaced"

echo "PASS: init-dtrack.sh — admin password handling + bug #978 + foreign-key safety rail (#1041 follow-up) + OSV opt-in (#1972)"
