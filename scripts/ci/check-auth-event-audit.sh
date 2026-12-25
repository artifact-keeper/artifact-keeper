#!/usr/bin/env bash
#
# CI gate for issue #1617 Phase 1: auth-event audit completeness.
#
# WHY THIS PIN IS LOAD-BEARING
# ----------------------------
# Compliance regimes (SOC 2 CC7, EU CRA) require a complete audit trail for
# authentication events and credential (API-token) lifecycle. Local-password
# login has always audited Login / LoginFailed / Logout, but the enterprise
# auth paths (OIDC / SAML / LDAP) and the API-token mint/revoke endpoints
# historically emitted NOTHING -- so federated logins and token lifecycle left
# no trail. Phase 1 closed that gap by emitting audit events on those paths.
#
# The structural risk this gate prevents: a future edit removes the audit
# call next to a token mint/revoke, or a new federated-login handler lands
# without an audit call, silently re-opening the coverage hole.
#
# This gate asserts, over PRODUCTION source (excluding `#[cfg(test)]` modules):
#   1. Every handler file that mints tokens (`generate_api_token`) also
#      references a shared token audit helper: `api_token_mint_audit_entry`
#      (the mint, with its expiry) or `api_token_audit_entry`.
#   1b. Revocations are audited inside `AuthService::revoke_api_token_as`
#      (GHSA-756c-4f93-5cmr): its body writes the root's `ApiTokenRevoked`
#      row with `api_token_audit_entry`, and `revoke_descendants` writes one
#      per cascaded token with `api_token_cascade_audit_entry`. Every handler
#      call of `revoke_api_token_as` passes a `Some(..)` surface (with `None`
#      the root's row is not written), and a handler that revokes any other
#      way (`.revoke_api_token(`, a raw `SET revoked_at`) must reference
#      `api_token_audit_entry` itself.
#   2. The SSO handler (`sso.rs`) references the shared federated-login audit
#      helper `audit_federated_login`, and each production `authenticate_federated`
#      call site is accompanied by at least one federated-login audit call.
#   3. The device-grant handler (`device.rs`, #3461) persists every minted
#      refresh JTI (so device-issued families take part in replay detection
#      and revocation, #1819) and audits token issuance, code issuance,
#      approval, denial, failed/throttled user-code attempts, replayed codes
#      and approvals that expire unredeemed.
#
# Mirrors the style of `scripts/ci/check-token-mint-surface.sh` (#1315).
# Exits non-zero (failing the build) on any drift.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HANDLERS_DIR="${1:-$ROOT/backend/src/api/handlers}"

python3 - "$HANDLERS_DIR" <<'PY'
import os
import sys

handlers_dir = sys.argv[1]


def production_lines(path):
    """Yield (lineno, code) for source lines OUTSIDE any #[cfg(test)] module."""
    in_test = False
    test_depth = 0
    depth = 0
    pending_cfg_test = False
    with open(path, encoding="utf-8") as fh:
        for lineno, raw in enumerate(fh, start=1):
            line = raw.rstrip("\n")
            stripped = line.strip()
            if not in_test:
                if stripped.startswith("#[cfg(test)]"):
                    pending_cfg_test = True
                elif pending_cfg_test and "mod " in stripped:
                    if "{" in line:
                        in_test = True
                        test_depth = depth
                        depth += line.count("{") - line.count("}")
                        pending_cfg_test = False
                        continue
                elif stripped and not stripped.startswith("//"):
                    if pending_cfg_test and "mod " not in stripped:
                        pending_cfg_test = False
            if in_test:
                depth += line.count("{") - line.count("}")
                if depth <= test_depth:
                    in_test = False
                continue
            depth += line.count("{") - line.count("}")
            code = line.split("//", 1)[0]
            yield lineno, code


def production_text(path):
    return "\n".join(code for _, code in production_lines(path))


errors = []

# --- 1. Token mint/revoke audit coverage -------------------------------------
for name in sorted(os.listdir(handlers_dir)):
    if not name.endswith(".rs"):
        continue
    path = os.path.join(handlers_dir, name)
    prod = production_text(path)
    if "generate_api_token" in prod and not (
        "api_token_audit_entry" in prod or "api_token_mint_audit_entry" in prod
    ):
        errors.append(
            f"handlers/{name} mints API tokens (generate_api_token) but does not "
            f"call a shared audit helper (`api_token_mint_audit_entry` or "
            f"`api_token_audit_entry`). Every mint and "
            f"revoke endpoint MUST emit an ApiTokenCreated / ApiTokenRevoked audit "
            f"event (#1617 Phase 1). Add a fire-and-forget audit call."
        )

# --- 1b. Token revocation audit coverage --------------------------------------
import re


def fn_body(text, name):
    """The brace-balanced body of the first `fn <name>(`, or None."""
    m = re.search(r"\bfn\s+" + re.escape(name) + r"\s*[(<]", text)
    if not m:
        return None
    i = text.find("{", m.end())
    if i == -1:
        return None
    depth = 0
    for j in range(i, len(text)):
        if text[j] == "{":
            depth += 1
        elif text[j] == "}":
            depth -= 1
            if depth == 0:
                return text[i:j + 1]
    return None


auth_service = os.path.join(handlers_dir, "..", "..", "services", "auth_service.rs")
if os.path.exists(auth_service):
    svc = production_text(auth_service)
    revoke_as = fn_body(svc, "revoke_api_token_as")
    cascade = fn_body(svc, "revoke_descendants")
    if revoke_as is None or not (
        "api_token_audit_entry(" in revoke_as and "AuditAction::ApiTokenRevoked" in revoke_as
    ):
        errors.append(
            "services/auth_service.rs: AuthService::revoke_api_token_as must write the "
            "root token's ApiTokenRevoked audit row with `api_token_audit_entry` "
            "(#1617 Phase 1, GHSA-756c-4f93-5cmr)."
        )
    if cascade is None or "api_token_cascade_audit_entry(" not in cascade:
        errors.append(
            "services/auth_service.rs: revoke_descendants must write an ApiTokenRevoked "
            "audit row for every cascaded token with `api_token_cascade_audit_entry` "
            "(GHSA-756c-4f93-5cmr)."
        )
else:
    errors.append(f"{auth_service} not found: the revocation audit cannot be checked.")

for name in sorted(os.listdir(handlers_dir)):
    if not name.endswith(".rs"):
        continue
    prod = production_text(os.path.join(handlers_dir, name))
    for m in re.finditer(r"\.revoke_api_token_as\s*\(", prod):
        depth, j = 1, m.end()
        while j < len(prod) and depth:
            depth += {"(": 1, ")": -1}.get(prod[j], 0)
            j += 1
        args = prod[m.end():j - 1].rstrip().rstrip(",")
        last = args.rsplit(",", 1)[-1].strip()
        if not last.startswith("Some("):
            line = prod.count("\n", 0, m.start()) + 1
            errors.append(
                f"handlers/{name}:{line}: revoke_api_token_as is called without a "
                f"`Some(..)` surface, so the revoked token's ApiTokenRevoked audit row "
                f"is not written (#1617 Phase 1)."
            )
    other = re.search(r"\.revoke_api_token\s*\(|SET\s+revoked_at\b", prod)
    if other and "api_token_audit_entry" not in prod:
        errors.append(
            f"handlers/{name} revokes API tokens outside revoke_api_token_as but does "
            f"not call `api_token_audit_entry`. Every revoke endpoint MUST emit an "
            f"ApiTokenRevoked audit event (#1617 Phase 1)."
        )

# --- 2. Federated (SSO) login audit coverage ---------------------------------
sso_path = os.path.join(handlers_dir, "sso.rs")
if not os.path.exists(sso_path):
    errors.append("handlers/sso.rs is missing; if it moved, point this check at its new path.")
else:
    sso_prod = production_text(sso_path)
    fed_sites = sso_prod.count("authenticate_federated")
    audit_calls = sso_prod.count("audit_federated_login")
    if fed_sites and "audit_federated_login" not in sso_prod:
        errors.append(
            "handlers/sso.rs runs federated logins (authenticate_federated) but "
            "never calls `audit_federated_login`. OIDC/SAML/LDAP logins MUST emit "
            "Login / LoginFailed audit events (#1617 Phase 1)."
        )
    elif fed_sites and audit_calls < fed_sites:
        errors.append(
            f"handlers/sso.rs has {fed_sites} federated-login call site(s) "
            f"(authenticate_federated) but only {audit_calls} `audit_federated_login` "
            f"call(s). Each federated-login path MUST record both its success (Login) "
            f"and failure (LoginFailed) outcome (#1617 Phase 1)."
        )

# --- 3. Device-grant mint and approval audit coverage ------------------------
device_path = os.path.join(handlers_dir, "device.rs")
if not os.path.exists(device_path):
    errors.append("handlers/device.rs is missing; if it moved, point this check at its new path.")
else:
    device_prod = production_text(device_path)
    if "generate_tokens_with_scope" in device_prod:
        required_markers = {
            "persist_refresh_jti_from_pair": "persist the minted refresh JTI for replay detection",
            "AuditAction::Login,": "audit device token issuance as a login",
            "AuditAction::DeviceCodeIssued": "audit device code issuance",
            "AuditAction::DeviceAuthorizationApproved": "audit device approvals",
            "AuditAction::DeviceAuthorizationDenied": "audit device denials",
            "AuditAction::DeviceAuthorizationFailed": "audit failed or throttled user-code attempts",
            "AuditAction::DeviceTokenRejected": "audit replayed device codes",
            "AuditAction::DeviceAuthorizationExpired": "audit approvals that expire unredeemed",
        }
        for marker, purpose in required_markers.items():
            if marker not in device_prod:
                errors.append(
                    f"handlers/device.rs mints device-grant tokens but does not {purpose} "
                    f"(missing `{marker}`)."
                )

if errors:
    sys.stderr.write("ERROR: auth-event audit coverage gap detected (issue #1617).\n\n")
    for e in errors:
        sys.stderr.write(f"  - {e}\n\n")
    sys.exit(1)

print("OK: auth-event audit coverage intact (SSO logins + token mint/revoke).")
PY
